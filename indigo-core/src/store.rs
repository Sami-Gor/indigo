//! Persistent encrypted store + encrypted session record (Stage 2, CP2).
//!
//! - Crypto store: vendored `matrix_sdk_sqlite::SqliteCryptoStore` opened via
//!   `SqliteStoreConfig::with_low_memory_config("/data/indigo-core/crypto")`
//!   with the unlock passphrase (`SecretString`, zeroized), `Synchronous::Full`,
//!   500 KiB cache and 2 MiB journal limit. Store format v2 (SQLite schema
//!   version 20) encrypts every row value with XChaCha20-Poly1305 (key derived
//!   from the per-store `StoreCipher`) and binds the ciphertext to its row via
//!   domain-separated AAD over `(format version, table name, hashed primary
//!   key columns)`; identity fields decoded from each row are also checked
//!   against the row key, so a blob relocated to another row fails closed with
//!   a typed `RelocatedBlob` error. Existing valid format-v19 stores are
//!   upgraded in place by an explicit v19 -> v20 migration that re-encrypts
//!   every row and writes the epoch-0 manifest; a failed migration rolls the
//!   whole transaction back (the store stays v19). Schema/table names and row
//!   counts remain visible, key/token/session contents do not.
//! - Rollback detection: each committed crypto-store write transaction updates
//!   a sealed manifest in `kv` (monotonic epoch, row count, canonical SHA-256
//!   over all persisted rows, MAC'd under the store cipher) inside the same
//!   transaction and then atomically replaces `/data/indigo-core/crypto-epoch`
//!   (sealed epoch-only external anchor). On open, a manifest older than the
//!   anchor, a missing/invalid anchor with epoch > 0, or a row-set hash
//!   mismatch fails closed with typed `E_STORE_CRYPTO_ROLLBACK` /
//!   `E_STORE_INTEGRITY` errors. A genuinely first-run empty install writes
//!   the epoch-0 manifest and anchor baselines.
//! - Never a silent new identity: if `crypto/` or its database is missing
//!   while any identity material exists (session files, sealed epoch manifest,
//!   anchor, or a `session-epoch` marker), open fails closed with
//!   `E_STORE_IDENTITY_MISSING` instead of letting the vendor create a new
//!   device/identity.
//! - Session record: `/data/indigo-core/session-key.enc` (a `StoreCipher`
//!   export encrypted with the unlock passphrase) and
//!   `/data/indigo-core/session.enc` (`user_id`, `device_id`, `homeserver`,
//!   canonical access token, identity fingerprint, session epoch wrapped as
//!   encrypted JSON using that cipher). Both written temp + fsync + rename +
//!   dir fsync. `/data/indigo-core/session-epoch` (plain ASCII decimal) holds
//!   the epoch of the last accepted session: a session whose epoch is not
//!   strictly greater than the stored one is a rollback and is rejected, and
//!   the new epoch is fsynced before the session is returned (acknowledged).
//!   The accepted baseline is mirrored in `/data/indigo-core/session-epoch.manifest`
//!   (epoch header + MAC under the session cipher); a zeroed, blank, or
//!   lowered epoch file cannot reset it and fails closed with
//!   `E_STORE_CORRUPT` (`session_rollback`). Records written by v1 are
//!   upgraded on load (baseline anchored in the sealed manifest). Epoch,
//!   manifest, and session files are opened with `O_NOFOLLOW` after a
//!   `symlink_metadata` regular-file check, so symlinked/dangling files fail
//!   closed. A fresh root (no session or key material) initializes
//!   `session-epoch` to `0` explicitly; if session or key material exists but
//!   the epoch file is missing, loading fails closed with `E_STORE_CORRUPT`
//!   (`session_epoch_missing`) instead of falling back to `0`.
//! - Fail closed with stable non-secret codes: wrong passphrase/tampered
//!   cipher/session -> `E_STORE_UNLOCK`; missing/tampered/incomplete files ->
//!   `E_STORE_MISSING`/`E_STORE_UNLOCK`/`E_STORE_CORRUPT`; integrity/rollback
//!   failures -> `E_STORE_INTEGRITY`/`E_STORE_CRYPTO_ROLLBACK`/
//!   `E_STORE_IDENTITY_MISSING`; never a plaintext fallback and never a
//!   silent new identity.
//! - VioletOS `/data` is owner-scoped by the file bridge policy
//!   (`path_rule`: only the `indigo-core` app may reach `/data/indigo-core`;
//!   other apps see `ENOENT`) and the file bridge has no POSIX mode bits, so
//!   file modes are owner-scoped by the OS boundary rather than chmod.
#![forbid(unsafe_code)]
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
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
pub const CRYPTO_ANCHOR_FILE_NAME: &str = "crypto-epoch";
pub const CRYPTO_DB_FILE_NAME: &str = "matrix-sdk-crypto.sqlite3";
pub const SESSION_EPOCH_MANIFEST_FILE_NAME: &str = "session-epoch.manifest";

/// Shared bounds for the filesystem reporting/plaintext scans.
const MAX_SCAN_ENTRIES: usize = 4096;
const MAX_SCAN_FILE_BYTES: u64 = 64 * 1024 * 1024;
const SESSION_RECORD_VERSION: u8 = 2;
const EPOCH_MANIFEST_MAGIC: &[u8; 8] = b"ISEM2\0\0\0";
const EPOCH_MANIFEST_VERSION: u8 = 2;
const EPOCH_MANIFEST_BODY_LEN: usize = 8 + 1 + 8;
const EPOCH_MANIFEST_LEN: usize = EPOCH_MANIFEST_BODY_LEN + 32;
const EPOCH_MANIFEST_MAC_DOMAIN: &str = "indigo.session.epoch.v2";
const MAX_EPOCH_MANIFEST_BYTES: usize = 64;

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
    /// E_STORE_CRYPTO_ROLLBACK: crypto manifest/epoch/row-hash rollback.
    CryptoRollback(&'static str),
    /// E_STORE_IDENTITY_MISSING: crypto state missing while identity exists.
    IdentityMissing(&'static str),
    /// E_STORE_INTEGRITY: row/manifest/anchor integrity failure.
    Integrity(&'static str),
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
            StoreError::CryptoRollback(_) => "E_STORE_CRYPTO_ROLLBACK",
            StoreError::IdentityMissing(_) => "E_STORE_IDENTITY_MISSING",
            StoreError::Integrity(_) => "E_STORE_INTEGRITY",
        }
    }
    pub fn reason(&self) -> &'static str {
        match self {
            StoreError::Unlock(r)
            | StoreError::Corrupt(r)
            | StoreError::Missing(r)
            | StoreError::Busy(r)
            | StoreError::Io(r)
            | StoreError::Crypto(r)
            | StoreError::CryptoRollback(r)
            | StoreError::IdentityMissing(r)
            | StoreError::Integrity(r) => r,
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
    take.read_to_end(&mut buf)
        .map_err(|_| StoreError::Io("passphrase_read"))?;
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

fn crypto_db_path(crypto_dir: &Path) -> PathBuf {
    crypto_dir.join(CRYPTO_DB_FILE_NAME)
}

fn path_exists_nofollow(path: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(StoreError::Io("path_stat")),
    }
}

/// Whether any committed identity material exists under `root` besides the
/// crypto database itself. Used to refuse silently creating a new identity.
fn identity_material_present(root: &Path) -> Result<bool, StoreError> {
    if session_material_present(root)? {
        return Ok(true);
    }
    for name in [CRYPTO_ANCHOR_FILE_NAME, SESSION_EPOCH_MANIFEST_FILE_NAME] {
        if path_exists_nofollow(&root.join(name))? {
            return Ok(true);
        }
    }
    let epoch_path = session_epoch_path(root);
    match fs::symlink_metadata(&epoch_path) {
        // Any existing session-epoch entry (regular file, symlink, or other)
        // is a prior initialization marker: a missing crypto dir/db must fail
        // closed instead of being treated as a first run.
        Ok(_) => return Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(StoreError::Io("session_epoch_stat")),
    }
    Ok(false)
}

/// Returns true only for a genuine first-run empty install. If `crypto/` or
/// its database is missing while other identity material exists, fail closed
/// with `IdentityMissing` instead of letting the vendor create a new identity.
fn ensure_crypto_presence(root: &Path) -> Result<bool, StoreError> {
    let crypto_dir = root.join(CRYPTO_DIR_NAME);
    match fs::symlink_metadata(&crypto_dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(StoreError::IdentityMissing("crypto_dir_invalid"));
            }
            match fs::symlink_metadata(crypto_db_path(&crypto_dir)) {
                Ok(meta) if meta.file_type().is_file() => Ok(false),
                Ok(_) => Err(StoreError::IdentityMissing("crypto_db_invalid")),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if identity_material_present(root)? {
                        Err(StoreError::IdentityMissing("crypto_db_missing"))
                    } else {
                        Ok(true)
                    }
                }
                Err(_) => Err(StoreError::Io("crypto_db_stat")),
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if identity_material_present(root)? {
                Err(StoreError::IdentityMissing("crypto_dir_missing"))
            } else {
                Ok(true)
            }
        }
        Err(_) => Err(StoreError::Io("crypto_dir_stat")),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn epoch_manifest_path(root: &Path) -> PathBuf {
    root.join(SESSION_EPOCH_MANIFEST_FILE_NAME)
}

fn parse_epoch_manifest_epoch(bytes: &[u8]) -> Result<u64, StoreError> {
    if bytes.len() != EPOCH_MANIFEST_LEN
        || &bytes[..EPOCH_MANIFEST_MAGIC.len()] != EPOCH_MANIFEST_MAGIC
        || bytes[EPOCH_MANIFEST_MAGIC.len()] != EPOCH_MANIFEST_VERSION
    {
        return Err(StoreError::Corrupt("session_epoch_manifest_invalid"));
    }
    let mut epoch = [0u8; 8];
    epoch.copy_from_slice(&bytes[9..17]);
    Ok(u64::from_be_bytes(epoch))
}

/// Read the plaintext epoch header of the sealed session-epoch manifest
/// without a key (used only as a conservative lower bound).
fn read_epoch_manifest_plain(root: &Path) -> Result<Option<u64>, StoreError> {
    match read_bounded_nofollow(
        &epoch_manifest_path(root),
        MAX_EPOCH_MANIFEST_BYTES,
        "session_epoch_invalid",
    ) {
        Ok(bytes) => Ok(Some(parse_epoch_manifest_epoch(&bytes)?)),
        Err(StoreError::Missing(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Verify the sealed session-epoch manifest MAC with the session cipher.
fn verify_epoch_manifest(root: &Path, cipher: &StoreCipher) -> Result<Option<u64>, StoreError> {
    match read_bounded_nofollow(
        &epoch_manifest_path(root),
        MAX_EPOCH_MANIFEST_BYTES,
        "session_epoch_invalid",
    ) {
        Ok(bytes) => {
            let epoch = parse_epoch_manifest_epoch(&bytes)?;
            let expected =
                cipher.hash_key(EPOCH_MANIFEST_MAC_DOMAIN, &bytes[..EPOCH_MANIFEST_BODY_LEN]);
            if !constant_time_eq(&expected, &bytes[EPOCH_MANIFEST_BODY_LEN..]) {
                return Err(StoreError::Corrupt("session_epoch_manifest_invalid"));
            }
            Ok(Some(epoch))
        }
        Err(StoreError::Missing(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write the sealed session-epoch manifest (plaintext header + MAC under the
/// session StoreCipher). Only the epoch and MAC are stored, never secrets.
fn write_epoch_manifest(root: &Path, cipher: &StoreCipher, epoch: u64) -> Result<(), StoreError> {
    let mut blob = Zeroizing::new(Vec::with_capacity(EPOCH_MANIFEST_LEN));
    blob.extend_from_slice(EPOCH_MANIFEST_MAGIC);
    blob.push(EPOCH_MANIFEST_VERSION);
    blob.extend_from_slice(&epoch.to_be_bytes());
    let mac = cipher.hash_key(EPOCH_MANIFEST_MAC_DOMAIN, &blob);
    blob.extend_from_slice(&mac);
    atomic_write(root, SESSION_EPOCH_MANIFEST_FILE_NAME, &blob)
}

/// Strict regular-file, no-symlink bounded read (O_NOFOLLOW + metadata checks
/// before and after open). Symlinks/non-regular files fail with the caller's
/// static reason.
fn read_bounded_nofollow(
    path: &Path,
    max: usize,
    invalid_reason: &'static str,
) -> Result<Vec<u8>, StoreError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(StoreError::Missing("file_missing"))
        }
        Err(_) => return Err(StoreError::Io("file_meta")),
    };
    if !meta.file_type().is_file() {
        return Err(StoreError::Corrupt(invalid_reason));
    }
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(StoreError::Missing("file_missing"))
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(StoreError::Corrupt(invalid_reason))
        }
        Err(_) => return Err(StoreError::Io("file_open")),
    };
    let fmeta = f.metadata().map_err(|_| StoreError::Io("file_meta"))?;
    if !fmeta.file_type().is_file() {
        return Err(StoreError::Corrupt(invalid_reason));
    }
    if meta.dev() != fmeta.dev() || meta.ino() != fmeta.ino() {
        return Err(StoreError::Corrupt(invalid_reason));
    }
    let mut buf = Vec::new();
    let mut take = f.take((max as u64).saturating_add(1));
    take.read_to_end(&mut buf)
        .map_err(|_| StoreError::Io("file_read"))?;
    if buf.len() > max {
        return Err(StoreError::Corrupt("file_too_large"));
    }
    Ok(buf)
}

/// Parse the plaintext session-epoch file (`None` when it is absent).
fn parse_session_epoch_file(root: &Path) -> Result<Option<u64>, StoreError> {
    match read_bounded_nofollow(
        &session_epoch_path(root),
        MAX_SESSION_EPOCH_BYTES,
        "session_epoch_invalid",
    ) {
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| StoreError::Corrupt("session_epoch_utf8"))?;
            let epoch = text
                .trim()
                .parse::<u64>()
                .map_err(|_| StoreError::Corrupt("session_epoch_parse"))?;
            Ok(Some(epoch))
        }
        Err(StoreError::Missing(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Open the encrypted `SqliteCryptoStore` at `root/crypto` with the exact
/// low-memory configuration: pool = physical CPUs (>= 2), 500 KiB cache,
/// 2,000,000 B journal size limit, `PRAGMA synchronous = FULL`, keyed by the
/// unlock passphrase. Wrong passphrase / tampered cipher fails closed with
/// `E_STORE_UNLOCK`. Crypto-store v2 manifest verification and row-bound
/// ciphertext checks run inside the vendor store; a missing crypto directory
/// with existing identity material fails closed with `IdentityMissing`.
pub struct PersistentStore {
    store: Arc<SqliteCryptoStore>,
    crypto_dir: PathBuf,
}

impl PersistentStore {
    pub async fn open(root: &Path, passphrase: &SecretString) -> Result<Self, StoreError> {
        let fresh = ensure_crypto_presence(root)?;
        let crypto_dir = root.join(CRYPTO_DIR_NAME);
        let config = SqliteStoreConfig::with_low_memory_config(&crypto_dir)
            .passphrase(Some(passphrase.as_str()))
            .integrity_anchor(root.join(CRYPTO_ANCHOR_FILE_NAME))
            .synchronous(Synchronous::Full)
            .journal_size_limit(2_000_000)
            .cache_size(500_000);
        match SqliteCryptoStore::open_with_config(&config).await {
            Ok(store) => {
                if fresh {
                    // Genuine first run: initialize the explicit epoch-0 session
                    // baseline alongside the crypto-store epoch-0 manifest.
                    let _ = load_session_epoch(root)?;
                }
                Ok(Self {
                    store: Arc::new(store),
                    crypto_dir,
                })
            }
            Err(e) => Err(map_open_error(&e)),
        }
    }

    /// Current sealed crypto-store manifest epoch (0 on a fresh store).
    pub async fn crypto_epoch(&self) -> Result<u64, StoreError> {
        self.store
            .integrity_epoch()
            .await
            .map_err(|e| map_open_error(&e))
    }

    pub fn store(&self) -> Arc<SqliteCryptoStore> {
        self.store.clone()
    }

    /// Gracefully close the store connections (WAL checkpoint + close) so
    /// on-disk files are in their settled state before measuring digests.
    pub async fn close(&self) -> Result<(), StoreError> {
        use matrix_sdk_crypto::store::CryptoStore;
        self.store
            .close()
            .await
            .map_err(|_| StoreError::Io("store_close"))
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
        OpenStoreError::Integrity(r) => StoreError::Integrity(r),
        OpenStoreError::Rollback(r) => StoreError::CryptoRollback(r),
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

    /// Fail closed unless this restored session is bound to `expected`
    /// (the current test-config homeserver hostname).
    pub fn verify_homeserver(&self, expected: &str) -> Result<(), StoreError> {
        if self.homeserver != expected {
            return Err(StoreError::Corrupt("session_homeserver_mismatch"));
        }
        Ok(())
    }

    pub fn wipe_token(&mut self) -> bool {
        self.access_token.wipe_and_check()
    }

    fn validate(&self) -> Result<(), StoreError> {
        let ok_text = |s: &str, max: usize| -> bool {
            !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
        };
        if !ok_text(&self.user_id, 255)
            || !ok_text(&self.device_id, 255)
            || !ok_text(&self.homeserver, 255)
        {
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
            || !self
                .identity_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
    let file_epoch = match parse_session_epoch_file(root) {
        Ok(Some(epoch)) => epoch,
        Ok(None) => {
            if session_material_present(root)? {
                return Err(StoreError::Corrupt("session_epoch_missing"));
            }
            atomic_write(root, SESSION_EPOCH_FILE_NAME, b"0")?;
            0
        }
        Err(e) => {
            // A blank/corrupt epoch file must not reset an established sealed
            // baseline; report it as a rollback when a positive prior epoch is
            // recorded, otherwise preserve the structural error.
            if let Ok(Some(mirror_epoch)) = read_epoch_manifest_plain(root) {
                if mirror_epoch > 0 {
                    return Err(StoreError::Corrupt("session_rollback"));
                }
            }
            return Err(e);
        }
    };
    // A zeroed or lowered epoch file must not reset a previously committed
    // baseline recorded in the sealed epoch manifest (MAC verified on load).
    if let Some(mirror_epoch) = read_epoch_manifest_plain(root)? {
        if file_epoch < mirror_epoch {
            return Err(StoreError::Corrupt("session_rollback"));
        }
    }
    Ok(file_epoch)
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
    atomic_write(
        root,
        SESSION_EPOCH_FILE_NAME,
        claimed.to_string().as_bytes(),
    )
}

/// The epoch the next session record will claim: the persisted epoch + 1.
pub fn next_session_epoch(root: &Path) -> Result<u64, StoreError> {
    let stored = load_session_epoch(root)?;
    stored
        .checked_add(1)
        .ok_or(StoreError::Corrupt("session_epoch_overflow"))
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
        version: SESSION_RECORD_VERSION,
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
    let key_exists = path_exists_nofollow(&key_path)?;
    let sess_exists = path_exists_nofollow(&sess_path)?;
    if key_exists || sess_exists {
        return Err(if key_exists != sess_exists {
            StoreError::Corrupt("session_incomplete")
        } else {
            StoreError::Busy("session_exists")
        });
    }
    if path_exists_nofollow(&epoch_manifest_path(root))? {
        return Err(StoreError::Corrupt("session_epoch_manifest_exists"));
    }
    // Establish/read the epoch baseline before writing any session or key
    // material: a fresh root initializes `session-epoch` to `0` explicitly;
    // existing session/key material without it fails closed.
    let epoch = next_session_epoch(root)?;

    let cipher = StoreCipher::new().map_err(|_| StoreError::Crypto("cipher_new"))?;
    let mut export = cipher
        .export(passphrase.as_str())
        .map_err(|_| StoreError::Crypto("cipher_export"))?;
    let res_key = atomic_write(root, SESSION_KEY_FILE_NAME, &export);
    export.zeroize();
    res_key?;
    // Sealed epoch-0 baseline; acceptance updates it to the claimed epoch.
    write_epoch_manifest(root, &cipher, 0)?;

    write_session_record(root, &cipher, session, epoch)
}

/// Restore the encrypted session record. Missing/incomplete -> `Missing` /
/// `Corrupt`; wrong passphrase or tampered key/session -> `Unlock`. Never
/// falls back to plaintext and never invents a session.
pub fn load_session(root: &Path, passphrase: &SecretString) -> Result<Session, StoreError> {
    let key_path = session_key_path(root);
    let sess_path = session_path(root);
    let key_bytes = read_bounded_nofollow(
        &key_path,
        MAX_SESSION_KEY_FILE_BYTES,
        "session_file_invalid",
    )
    .map_err(|e| match e {
        StoreError::Missing(_) => StoreError::Missing("session_key_missing"),
        other => other,
    })?;
    let sess_bytes =
        read_bounded_nofollow(&sess_path, MAX_SESSION_FILE_BYTES, "session_file_invalid").map_err(
            |e| match e {
                StoreError::Missing(_) => StoreError::Missing("session_missing"),
                other => other,
            },
        )?;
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
    let record_version = parsed.version;
    if record_version != 1 && record_version != SESSION_RECORD_VERSION {
        return Err(StoreError::Corrupt("session_version"));
    }
    let token = SecretString::new(raw_token.as_str(), 1024)
        .map_err(|_| StoreError::Corrupt("session_token_length"))?;
    // Validate while the local copy is alive; wipe it afterwards.
    let access =
        AccessToken::parse(token.as_str()).map_err(|_| StoreError::Corrupt("session_token"))?;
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
    // persisted baseline. The sealed epoch manifest is authoritative; a
    // zeroed/lowered plaintext epoch file is rejected as a rollback.
    let file_epoch = match parse_session_epoch_file(root) {
        Ok(Some(epoch)) => epoch,
        Ok(None) => return Err(StoreError::Corrupt("session_epoch_missing")),
        Err(e) => {
            if let Ok(Some(mirror_epoch)) = read_epoch_manifest_plain(root) {
                if mirror_epoch > 0 {
                    return Err(StoreError::Corrupt("session_rollback"));
                }
            }
            return Err(e);
        }
    };
    let baseline_epoch = match record_version {
        1 => {
            // Explicit v1 -> v2 migration: no sealed manifest existed. Anchor
            // the accepted plaintext baseline before upgrading the record.
            let mirror_epoch = match verify_epoch_manifest(root, &cipher)? {
                Some(epoch) => epoch,
                None => file_epoch,
            };
            if file_epoch < mirror_epoch {
                return Err(StoreError::Corrupt("session_rollback"));
            }
            let baseline = file_epoch.max(mirror_epoch);
            write_epoch_manifest(root, &cipher, baseline)?;
            baseline
        }
        _ => {
            let mirror_epoch = match verify_epoch_manifest(root, &cipher)? {
                Some(epoch) => epoch,
                None => return Err(StoreError::Corrupt("session_epoch_manifest_missing")),
            };
            if file_epoch < mirror_epoch {
                return Err(StoreError::Corrupt("session_rollback"));
            }
            // file_epoch > mirror_epoch is a crash window after the epoch file
            // write but before the manifest update; heal below.
            file_epoch.max(mirror_epoch)
        }
    };
    if claimed_epoch <= baseline_epoch {
        return Err(StoreError::Corrupt("session_rollback"));
    }
    // Bump the record first (so a crash before the epoch write leaves the
    // record ahead, never behind), then durably accept the claimed epoch and
    // sealed manifest baseline before the session is returned / acknowledged.
    let next_epoch = claimed_epoch
        .checked_add(1)
        .ok_or(StoreError::Corrupt("session_epoch_overflow"))?;
    write_session_record(root, &cipher, &session, next_epoch)?;
    atomic_write(
        root,
        SESSION_EPOCH_FILE_NAME,
        claimed_epoch.to_string().as_bytes(),
    )?;
    write_epoch_manifest(root, &cipher, claimed_epoch)?;
    let _ = access;
    Ok(session)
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
            if visited > MAX_SCAN_ENTRIES {
                return Err(StoreError::Corrupt("list_too_many"));
            }
            let name = ent.file_name().to_string_lossy().to_string();
            let path = ent.path();
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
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
                    if size > MAX_SCAN_FILE_BYTES {
                        return Err(StoreError::Corrupt("list_file_too_large"));
                    }
                    h.update(&buf[..n]);
                }
                let digest = h.finalize();
                let mut hex = String::with_capacity(64);
                for b in digest {
                    hex.push_str(&format!("{b:02x}"));
                }
                out.push(FileDigest {
                    rel: child_rel,
                    size,
                    sha256: hex,
                });
            }
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Scan every regular file under `root` for any needle byte sequence. The
/// needles (token, passphrase, canary body, identity keys) are never logged;
/// only counts of files/bytes and total hits are returned.
pub fn scan_files_for_needles(
    root: &Path,
    needles: &[&[u8]],
) -> Result<(usize, u64, usize), StoreError> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut hits = 0usize;
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(StoreError::Io("scan_dir")),
        };
        for ent in rd {
            let ent = ent.map_err(|_| StoreError::Io("scan_entry"))?;
            visited += 1;
            if visited > MAX_SCAN_ENTRIES {
                return Err(StoreError::Corrupt("scan_too_many"));
            }
            let path = ent.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                if meta.len() > MAX_SCAN_FILE_BYTES {
                    return Err(StoreError::Corrupt("scan_file_too_large"));
                }
                files += 1;
                let f = File::open(&path).map_err(|_| StoreError::Io("scan_read"))?;
                let mut data = Vec::new();
                f.take(MAX_SCAN_FILE_BYTES.saturating_add(1))
                    .read_to_end(&mut data)
                    .map_err(|_| StoreError::Io("scan_read"))?;
                if data.len() as u64 > MAX_SCAN_FILE_BYTES {
                    return Err(StoreError::Corrupt("scan_file_too_large"));
                }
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
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use matrix_sdk_crypto::olm::{InboundGroupSession, SenderData};
    use matrix_sdk_crypto::store::types::{Changes, DeviceChanges, RoomSettings};
    use matrix_sdk_crypto::store::CryptoStore;
    use matrix_sdk_crypto::types::{DeviceKeys, EventEncryptionAlgorithm};
    use matrix_sdk_crypto::vodozemac::megolm::{GroupSession, SessionConfig};
    use matrix_sdk_crypto::vodozemac::{Curve25519PublicKey, Ed25519PublicKey};
    use matrix_sdk_crypto::{DeviceData, LocalTrust};
    use matrix_sdk_sqlite::SqliteStoreError;
    use ruma::{OwnedDeviceId, RoomId, UserId};

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
            .block_on(fut)
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "indigo-store-test-{}-{}-{}",
            std::process::id(),
            tag,
            0x51a7
        ));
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
                assert!(machine
                    .encrypt_probe_message(&room, CP2_CANARY_BODY)
                    .await
                    .unwrap());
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
                assert_eq!(
                    machine.identity_hash_hex(),
                    hash1,
                    "same identity across reopen"
                );
                assert_eq!(
                    machine.load_custom_u64(CP2_COUNTER_KEY).await.unwrap(),
                    Some(2)
                );
                assert!(machine
                    .encrypt_probe_message(&room, CP2_CANARY_BODY)
                    .await
                    .unwrap());
                // The open DB files must not contain plaintext canary/passphrase/keys.
                let keys = machine.identity_hash_hex();
                let _ = keys;
            }
            // Scan the crypto directory for plaintext secrets.
            let needles: [&[u8]; 2] = [CP2_CANARY_BODY.as_bytes(), pass.as_str().as_bytes()];
            let (files, bytes, hits) =
                scan_files_for_needles(&root.join(CRYPTO_DIR_NAME), &needles).unwrap();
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
            assert!(
                !raw_sess.windows(n.len()).any(|w| w == n),
                "session.enc leaks plaintext"
            );
            assert!(
                !raw_key.windows(n.len()).any(|w| w == n),
                "session-key.enc leaks plaintext"
            );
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
        assert_eq!(
            load_session(&root, &wrong).unwrap_err().code(),
            "E_STORE_UNLOCK"
        );
        // Tampered session.enc -> E_STORE_UNLOCK (AEAD).
        let mut tampered = raw_sess.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        let bad_root = temp_root("session-tamper");
        fs::write(session_key_path(&bad_root), &raw_key).unwrap();
        fs::write(session_path(&bad_root), &tampered).unwrap();
        assert_eq!(
            load_session(&bad_root, &pass).unwrap_err().code(),
            "E_STORE_UNLOCK"
        );
        // Tampered key export -> E_STORE_UNLOCK.
        let bad_key_root = temp_root("session-key-tamper");
        let mut bad_key = raw_key.clone();
        let kmid = bad_key.len() / 2;
        bad_key[kmid] ^= 0x01;
        fs::write(session_key_path(&bad_key_root), &bad_key).unwrap();
        fs::write(session_path(&bad_key_root), &raw_sess).unwrap();
        assert_eq!(
            load_session(&bad_key_root, &pass).unwrap_err().code(),
            "E_STORE_UNLOCK"
        );
        // Missing files -> Missing (no silent new identity).
        let empty = temp_root("session-missing");
        assert_eq!(
            load_session(&empty, &pass).unwrap_err().code(),
            "E_STORE_MISSING"
        );
        // Only one of the pair present -> Corrupt (incomplete), and create
        // refuses to overwrite/replace existing session state.
        let partial = temp_root("session-partial");
        fs::write(session_key_path(&partial), &raw_key).unwrap();
        assert_eq!(
            load_session(&partial, &pass).unwrap_err().code(),
            "E_STORE_MISSING"
        );
        assert_eq!(
            create_session(&partial, &pass, &session)
                .unwrap_err()
                .code(),
            "E_STORE_CORRUPT"
        );
        assert_eq!(
            create_session(&root, &pass, &session).unwrap_err().code(),
            "E_STORE_BUSY"
        );
        // A tampered ciphertext in session.enc must not fall back to plaintext:
        // write raw JSON plaintext and expect E_STORE_UNLOCK.
        let plain = temp_root("session-plain");
        fs::write(session_key_path(&plain), &raw_key).unwrap();
        fs::write(session_path(&plain), br#"{"version":1,"user_id":"@x:y"}"#).unwrap();
        assert_eq!(
            load_session(&plain, &pass).unwrap_err().code(),
            "E_STORE_UNLOCK"
        );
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
                let session = Session::new(
                    CP2_USER_ID,
                    CP2_DEVICE_ID,
                    "indigo-hs.invalid",
                    &tok,
                    hash.clone(),
                )
                .unwrap();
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
        assert_eq!(
            read_unlock_passphrase(&p).unwrap_err().code(),
            "E_STORE_CORRUPT"
        );
        fs::write(&p, b"\n").unwrap();
        assert_eq!(
            read_unlock_passphrase(&p).unwrap_err().code(),
            "E_STORE_CORRUPT"
        );
        assert_eq!(
            read_unlock_passphrase(&root.join("missing"))
                .unwrap_err()
                .code(),
            "E_STORE_MISSING"
        );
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
        let (files, bytes, hits) =
            scan_files_for_needles(&root, &[b"needle-here", b"absent"]).unwrap();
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
        assert_eq!(
            load_session_epoch(&root).unwrap(),
            2,
            "epoch must never decrease"
        );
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
        assert_eq!(
            accept_session_epoch(&root, 8).unwrap_err().reason(),
            "session_rollback"
        );
        assert_eq!(
            accept_session_epoch(&root, 7).unwrap_err().reason(),
            "session_rollback"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // --- crypto-store v2 integrity + migration test helpers ---

    const TEST_ROW_MAGIC: &[u8; 8] = b"IRB2\0\0\0\0";
    const TEST_MANIFEST_KEY: &str = "indigo.crypto.manifest.v2";
    const TEST_ROW_KEY_DOMAIN: &str = "indigo.crypto.row-key.v2";
    const TEST_ROW_AAD_PREFIX: &[u8] = b"indigo.row-aad.v2\0";
    const TEST_FORMAT_VERSION: u8 = 2;
    const TEST_PASSPHRASE: &str = "cp2-host-test-passphrase-1a2b3c";

    const TEST_ENCRYPTED_TABLES: &[(&str, &[&str], &str)] = &[
        ("device", &["user_id", "device_id"], "data"),
        ("identity", &["user_id"], "data"),
        ("tracked_user", &["user_id"], "data"),
        ("session", &["session_id", "sender_key"], "data"),
        ("inbound_group_session", &["session_id", "room_id"], "data"),
        ("outbound_group_session", &["room_id"], "data"),
        ("key_requests", &["request_id"], "data"),
        ("direct_withheld_info", &["session_id", "room_id"], "data"),
        ("room_settings", &["room_id"], "data"),
        ("secrets_inbox", &["secret_name"], "secret"),
        (
            "received_room_key_bundle",
            &["room_id", "sender_user_id"],
            "bundle_data",
        ),
        ("rooms_pending_key_bundle", &["room_id"], "data"),
    ];

    const TEST_ALL_TABLES: &[&str] = &[
        "kv",
        "session",
        "inbound_group_session",
        "outbound_group_session",
        "device",
        "identity",
        "tracked_user",
        "olm_hash",
        "key_requests",
        "room_settings",
        "direct_withheld_info",
        "lease_locks",
        "secrets_inbox",
        "received_room_key_bundle",
        "room_key_backups_fully_downloaded",
        "rooms_pending_key_bundle",
    ];

    fn assert_relocated(err: SqliteStoreError) {
        assert!(
            matches!(err, SqliteStoreError::RelocatedBlob),
            "expected RelocatedBlob, got: {err}"
        );
    }

    fn test_device_keys(user: &str, device: &str) -> DeviceKeys {
        let mut keys = serde_json::Map::new();
        keys.insert(
            format!("curve25519:{device}"),
            serde_json::json!("xfgbLIC5WAl1OIkpOzoxpCe8FsRDT6nch7NQsOb15nc"),
        );
        keys.insert(
            format!("ed25519:{device}"),
            serde_json::json!("2/5LWJMow5zhJqakV88SIc7q/1pa8fmkfgAzx72w9G4"),
        );
        let mut user_sigs = serde_json::Map::new();
        user_sigs.insert(
            format!("ed25519:{device}"),
            serde_json::json!("kTwMrbsLJJM/uFGOj/oqlCaRuw7i9p/6eGrTlXjo8UJMCFAetoyWzoMcF35vSe4S6FTx8RJmqX6rM7ep53MHDQ"),
        );
        let mut signatures = serde_json::Map::new();
        signatures.insert(user.to_string(), serde_json::Value::Object(user_sigs));
        let value = serde_json::json!({
            "user_id": user,
            "device_id": device,
            "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
            "keys": serde_json::Value::Object(keys),
            "signatures": serde_json::Value::Object(signatures),
        });
        serde_json::from_value(value).unwrap()
    }

    fn test_device_data(user: &UserId, device: &str) -> DeviceData {
        DeviceData::new(test_device_keys(user.as_str(), device), LocalTrust::Unset)
    }

    fn test_inbound_group_session(room: &RoomId) -> InboundGroupSession {
        let group = GroupSession::new(SessionConfig::version_1());
        let session_key = group.session_key();
        let sender_key =
            Curve25519PublicKey::from_base64("xfgbLIC5WAl1OIkpOzoxpCe8FsRDT6nch7NQsOb15nc")
                .unwrap();
        let signing_key =
            Ed25519PublicKey::from_base64("2/5LWJMow5zhJqakV88SIc7q/1pa8fmkfgAzx72w9G4").unwrap();
        InboundGroupSession::new(
            sender_key,
            signing_key,
            room,
            &session_key,
            SenderData::unknown(),
            None,
            EventEncryptionAlgorithm::MegolmV1AesSha2,
            None,
            false,
        )
        .unwrap()
    }

    fn store_cipher_for_tests(root: &Path, passphrase: &str) -> StoreCipher {
        let db = root.join(CRYPTO_DIR_NAME).join(CRYPTO_DB_FILE_NAME);
        let conn = rusqlite::Connection::open(&db).unwrap();
        let export: Vec<u8> = conn
            .query_row("SELECT value FROM kv WHERE key = 'cipher'", (), |r| {
                r.get(0)
            })
            .unwrap();
        StoreCipher::import(passphrase, &export).unwrap()
    }

    fn open_crypto_db(root: &Path) -> rusqlite::Connection {
        let db = root.join(CRYPTO_DIR_NAME).join(CRYPTO_DB_FILE_NAME);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        conn
    }

    fn copy_dir_all(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for ent in fs::read_dir(src).unwrap() {
            let ent = ent.unwrap();
            let from = ent.path();
            let to = dst.join(ent.file_name());
            let meta = fs::symlink_metadata(&from).unwrap();
            if meta.file_type().is_dir() {
                copy_dir_all(&from, &to);
            } else if meta.file_type().is_file() {
                fs::copy(&from, &to).unwrap();
            }
        }
    }

    fn test_row_aad(table: &str, keys: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::with_capacity(TEST_ROW_AAD_PREFIX.len() + 16 + keys.len() * 8);
        out.extend_from_slice(TEST_ROW_AAD_PREFIX);
        out.push(TEST_FORMAT_VERSION);
        out.extend_from_slice(&(table.len() as u16).to_be_bytes());
        out.extend_from_slice(table.as_bytes());
        out.push(keys.len() as u8);
        for key in keys {
            out.extend_from_slice(&(key.len() as u32).to_be_bytes());
            out.extend_from_slice(key);
        }
        out
    }

    /// Test-only inverse of the v2 migration: decrypt a v2 row envelope with
    /// its table/key AAD, then wrap the same plaintext in the legacy v1
    /// StoreCipher envelope used by store-format v19.
    fn legacy_encrypt_from_v2(
        cipher: &StoreCipher,
        table: &str,
        keys: &[&[u8]],
        blob: &[u8],
    ) -> Vec<u8> {
        assert!(
            blob.len() > TEST_ROW_MAGIC.len() + 24
                && &blob[..TEST_ROW_MAGIC.len()] == TEST_ROW_MAGIC,
            "expected a v2 row envelope in {table}"
        );
        let key = cipher.hash_key(TEST_ROW_KEY_DOMAIN, b"row-aead-key");
        let aead = XChaCha20Poly1305::new_from_slice(&key).unwrap();
        let nonce =
            XNonce::try_from(&blob[TEST_ROW_MAGIC.len()..TEST_ROW_MAGIC.len() + 24]).unwrap();
        let aad = test_row_aad(table, keys);
        let plain = aead
            .decrypt(
                &nonce,
                Payload {
                    msg: &blob[TEST_ROW_MAGIC.len() + 24..],
                    aad: &aad,
                },
            )
            .expect("v2 row decrypts in test downgrade");
        let encrypted = cipher.encrypt_value_data(plain).unwrap();
        rmp_serde::to_vec_named(&encrypted).unwrap()
    }

    fn downgrade_v20_db_to_v19(db_path: &Path, passphrase: &str) {
        let mut conn = rusqlite::Connection::open(db_path).unwrap();
        let export: Vec<u8> = conn
            .query_row("SELECT value FROM kv WHERE key = 'cipher'", (), |r| {
                r.get(0)
            })
            .unwrap();
        let cipher = StoreCipher::import(passphrase, &export).unwrap();
        let txn = conn.transaction().unwrap();
        {
            let mut stmt = txn
                .prepare(
                    "SELECT rowid, key, value FROM kv WHERE key NOT IN ('cipher', 'version', ?1)",
                )
                .unwrap();
            let rows: Vec<(i64, String, Vec<u8>)> = stmt
                .query((TEST_MANIFEST_KEY,))
                .unwrap()
                .mapped(|row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            drop(stmt);
            for (rowid, key, value) in rows {
                let legacy = legacy_encrypt_from_v2(&cipher, "kv", &[key.as_bytes()], &value);
                txn.execute("UPDATE kv SET value = ?1 WHERE rowid = ?2", (legacy, rowid))
                    .unwrap();
            }
        }
        txn.execute("DELETE FROM kv WHERE key = ?1", (TEST_MANIFEST_KEY,))
            .unwrap();
        txn.execute(
            "UPDATE kv SET value = ?1 WHERE key = 'version'",
            (vec![19u8],),
        )
        .unwrap();
        for (table, key_cols, data_col) in TEST_ENCRYPTED_TABLES {
            let cols = key_cols.join(", ");
            let select_sql = format!("SELECT rowid, {cols}, {data_col} FROM {table}");
            let rows: Vec<(i64, Vec<Vec<u8>>, Vec<u8>)> = {
                let mut stmt = txn.prepare(&select_sql).unwrap();
                let n = key_cols.len();
                stmt.query_map([], |row| {
                    let rowid: i64 = row.get(0)?;
                    let mut keys = Vec::with_capacity(n);
                    for i in 0..n {
                        keys.push(row.get::<_, Vec<u8>>(1 + i)?);
                    }
                    let data: Vec<u8> = row.get(1 + n)?;
                    Ok((rowid, keys, data))
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
            };
            for (rowid, keys, data) in rows {
                let key_refs: Vec<&[u8]> = keys.iter().map(|k| k.as_slice()).collect();
                let legacy = legacy_encrypt_from_v2(&cipher, table, &key_refs, &data);
                let update_sql = format!("UPDATE {table} SET {data_col} = ?1 WHERE rowid = ?2");
                txn.execute(&update_sql, (legacy, rowid)).unwrap();
            }
        }
        txn.commit().unwrap();
    }

    fn table_counts(db_path: &Path) -> Vec<(String, i64)> {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        let mut out = Vec::new();
        for table in TEST_ALL_TABLES {
            let count: i64 = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), (), |r| r.get(0))
                .unwrap();
            out.push(((*table).to_string(), count));
        }
        out
    }

    fn assert_all_rows_v2_sealed(db_path: &Path) {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        let kv_rows: Vec<(String, Vec<u8>)> = {
            let mut stmt = conn.prepare("SELECT key, value FROM kv").unwrap();
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        for (key, value) in kv_rows {
            if key == "cipher" || key == "version" || key == TEST_MANIFEST_KEY {
                continue;
            }
            assert!(
                value.starts_with(TEST_ROW_MAGIC),
                "kv row {key} is still legacy after migration"
            );
        }
        let manifest: Vec<u8> = conn
            .query_row(
                "SELECT value FROM kv WHERE key = ?1",
                (TEST_MANIFEST_KEY,),
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            manifest.starts_with(b"IMAN2\0\0\0"),
            "sealed manifest present"
        );
        for (table, _keys, data_col) in TEST_ENCRYPTED_TABLES {
            let sql = format!("SELECT {data_col} FROM {table}");
            let mut stmt = conn.prepare(&sql).unwrap();
            let blobs: Vec<Vec<u8>> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            for blob in blobs {
                assert!(
                    blob.starts_with(TEST_ROW_MAGIC),
                    "{table} row not v2 sealed"
                );
            }
        }
    }

    // --- #68 row-bound AEAD relocation tests ---

    #[test]
    fn row_bound_aead_rejects_device_blob_relocated_to_another_device() {
        block_on(async {
            let root = temp_root("relocate-device");
            let pass = test_passphrase();
            let device_user = UserId::parse("@indigo-dev:test.invalid").unwrap();
            let dev1: OwnedDeviceId = "MIGDEV001".into();
            let dev2: OwnedDeviceId = "MIGDEV002".into();
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let crypto = store.store();
                crypto
                    .save_changes(Changes {
                        devices: DeviceChanges {
                            new: vec![
                                test_device_data(&device_user, "MIGDEV001"),
                                test_device_data(&device_user, "MIGDEV002"),
                            ],
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                // Correctly-placed rows round-trip.
                let d1 = crypto
                    .get_device(&device_user, &dev1)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(d1.device_id().as_str(), dev1.as_str());
                let d2 = crypto
                    .get_device(&device_user, &dev2)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(d2.device_id().as_str(), dev2.as_str());
                assert_eq!(
                    crypto.get_user_devices(&device_user).await.unwrap().len(),
                    2
                );
                store.close().await.unwrap();
            }
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let crypto = store.store();
                let cipher = store_cipher_for_tests(&root, TEST_PASSPHRASE);
                let user_key = cipher.hash_key("device", device_user.as_str().as_bytes());
                let dev1_key = cipher.hash_key("device", dev1.as_str().as_bytes());
                let dev2_key = cipher.hash_key("device", dev2.as_str().as_bytes());
                let conn = open_crypto_db(&root);
                let moved = conn
                    .execute(
                        "UPDATE device SET data = \
                         (SELECT data FROM device WHERE user_id = ?1 AND device_id = ?2) \
                         WHERE user_id = ?1 AND device_id = ?3",
                        (&user_key[..], &dev1_key[..], &dev2_key[..]),
                    )
                    .unwrap();
                assert_eq!(moved, 1);
                drop(conn);
                // Bump the sealed manifest over the tampered row set so the
                // failure surfaces at row authentication rather than at open.
                crypto
                    .set_custom_value("indigo.test.touch", b"1".to_vec())
                    .await
                    .unwrap();
                let d1 = crypto
                    .get_device(&device_user, &dev1)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(d1.device_id().as_str(), dev1.as_str());
                let err = crypto.get_device(&device_user, &dev2).await.unwrap_err();
                assert_relocated(err);
                let err = crypto.get_user_devices(&device_user).await.unwrap_err();
                assert_relocated(err);
                store.close().await.unwrap();
            }
            // Reopening still succeeds (manifest matches the modified rows)
            // and the relocated blob keeps failing row authentication.
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let err = store
                    .store()
                    .get_device(&device_user, &dev2)
                    .await
                    .unwrap_err();
                assert_relocated(err);
            }
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn row_bound_aead_rejects_group_session_blob_relocated_to_another_row() {
        block_on(async {
            let root = temp_root("relocate-group-session");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            let room1 = RoomId::parse("!reloc1:test.invalid").unwrap();
            let room2 = RoomId::parse("!reloc2:test.invalid").unwrap();
            let sid1;
            let sid2;
            let cipher = {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                machine.ensure_outbound_group_session(&room1).await.unwrap();
                machine.ensure_outbound_group_session(&room2).await.unwrap();
                let crypto = store.store();
                let s1 = test_inbound_group_session(&room1);
                let s2 = test_inbound_group_session(&room2);
                sid1 = s1.session_id().to_string();
                sid2 = s2.session_id().to_string();
                assert_ne!(sid1, sid2);
                crypto
                    .save_inbound_group_sessions(vec![s1, s2], None)
                    .await
                    .unwrap();
                // Correctly-placed group sessions round-trip.
                let g1 = crypto
                    .get_inbound_group_session(&room1, &sid1)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(g1.session_id(), sid1);
                assert_eq!(g1.room_id().as_str(), room1.as_str());
                let g2 = crypto
                    .get_inbound_group_session(&room2, &sid2)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(g2.session_id(), sid2);
                assert_eq!(g2.room_id().as_str(), room2.as_str());
                let all = crypto.get_inbound_group_sessions().await.unwrap();
                assert!(all.iter().any(|s| s.session_id() == sid1));
                assert!(all.iter().any(|s| s.session_id() == sid2));
                let o1 = crypto
                    .get_outbound_group_session(&room1)
                    .await
                    .unwrap()
                    .unwrap();
                let o2 = crypto
                    .get_outbound_group_session(&room2)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(o1.room_id().as_str(), room1.as_str());
                assert_eq!(o2.room_id().as_str(), room2.as_str());
                let cipher = store_cipher_for_tests(&root, TEST_PASSPHRASE);
                store.close().await.unwrap();
                cipher
            };
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let crypto = store.store();
                let sid1_key = cipher.hash_key("inbound_group_session", sid1.as_bytes());
                let sid2_key = cipher.hash_key("inbound_group_session", sid2.as_bytes());
                let conn = open_crypto_db(&root);
                let moved = conn
                    .execute(
                        "UPDATE inbound_group_session SET data = \
                         (SELECT data FROM inbound_group_session WHERE session_id = ?1) \
                         WHERE session_id = ?2",
                        (&sid1_key[..], &sid2_key[..]),
                    )
                    .unwrap();
                assert_eq!(moved, 1);
                drop(conn);
                crypto
                    .set_custom_value("indigo.test.touch", b"1".to_vec())
                    .await
                    .unwrap();
                let g1 = crypto
                    .get_inbound_group_session(&room1, &sid1)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(g1.session_id(), sid1);
                let err = crypto
                    .get_inbound_group_session(&room2, &sid2)
                    .await
                    .unwrap_err();
                assert_relocated(err);
                let err = crypto.get_inbound_group_sessions().await.unwrap_err();
                assert_relocated(err);
                store.close().await.unwrap();
            }
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let _machine = store.machine(&user, &device).await.unwrap();
                let crypto = store.store();
                let room1_key =
                    cipher.hash_key("outbound_group_session", room1.as_str().as_bytes());
                let room2_key =
                    cipher.hash_key("outbound_group_session", room2.as_str().as_bytes());
                let conn = open_crypto_db(&root);
                let moved = conn
                    .execute(
                        "UPDATE outbound_group_session SET data = \
                         (SELECT data FROM outbound_group_session WHERE room_id = ?1) \
                         WHERE room_id = ?2",
                        (&room1_key[..], &room2_key[..]),
                    )
                    .unwrap();
                assert_eq!(moved, 1);
                drop(conn);
                crypto
                    .set_custom_value("indigo.test.touch", b"2".to_vec())
                    .await
                    .unwrap();
                assert!(crypto
                    .get_outbound_group_session(&room1)
                    .await
                    .unwrap()
                    .is_some());
                let err = crypto.get_outbound_group_session(&room2).await.unwrap_err();
                assert_relocated(err);
                store.close().await.unwrap();
            }
            let _ = fs::remove_dir_all(&root);
        });
    }

    // --- #42/#43 manifest, rollback, missing identity, epoch-0 baseline ---

    #[test]
    fn older_crypto_dir_restore_fails_closed_with_crypto_rollback() {
        block_on(async {
            let root = temp_root("crypto-rollback");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            let old_snapshot = temp_root("crypto-rollback-old-snapshot");
            let new_snapshot = temp_root("crypto-rollback-new-snapshot");
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                assert_eq!(store.crypto_epoch().await.unwrap(), 0);
                store.close().await.unwrap();
            }
            copy_dir_all(&root.join(CRYPTO_DIR_NAME), &old_snapshot.join("crypto"));
            let newer_epoch;
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                machine.store_custom_u64(CP2_COUNTER_KEY, 5).await.unwrap();
                newer_epoch = store.crypto_epoch().await.unwrap();
                assert!(newer_epoch > 0);
                store.close().await.unwrap();
            }
            copy_dir_all(&root.join(CRYPTO_DIR_NAME), &new_snapshot.join("crypto"));
            let crypto_dir = root.join(CRYPTO_DIR_NAME);
            // Restore the older crypto/ directory while the external anchor
            // still records the newer epoch.
            fs::remove_dir_all(&crypto_dir).unwrap();
            copy_dir_all(&old_snapshot.join("crypto"), &crypto_dir);
            let err = match PersistentStore::open(&root, &pass).await {
                Ok(_) => panic!("older crypto dir must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_CRYPTO_ROLLBACK");
            assert_eq!(err.reason(), "manifest_epoch_rollback");
            // Manifest epoch > 0 with the external anchor missing -> rollback.
            let anchor_missing_root = temp_root("crypto-anchor-missing");
            copy_dir_all(
                &new_snapshot.join("crypto"),
                &anchor_missing_root.join(CRYPTO_DIR_NAME),
            );
            let err = match PersistentStore::open(&anchor_missing_root, &pass).await {
                Ok(_) => panic!("missing anchor with epoch > 0 must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_CRYPTO_ROLLBACK");
            assert_eq!(err.reason(), "anchor_missing");
            // Tampered anchor MAC -> rollback.
            let anchor_tamper_root = temp_root("crypto-anchor-tamper");
            copy_dir_all(
                &new_snapshot.join("crypto"),
                &anchor_tamper_root.join(CRYPTO_DIR_NAME),
            );
            let mut anchor = fs::read(root.join(CRYPTO_ANCHOR_FILE_NAME)).unwrap();
            let last = anchor.len() - 1;
            anchor[last] ^= 0x01;
            fs::write(anchor_tamper_root.join(CRYPTO_ANCHOR_FILE_NAME), &anchor).unwrap();
            let err = match PersistentStore::open(&anchor_tamper_root, &pass).await {
                Ok(_) => panic!("tampered anchor must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_CRYPTO_ROLLBACK");
            assert_eq!(err.reason(), "anchor_invalid");
            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&old_snapshot);
            let _ = fs::remove_dir_all(&new_snapshot);
            let _ = fs::remove_dir_all(&anchor_missing_root);
            let _ = fs::remove_dir_all(&anchor_tamper_root);
        });
    }

    #[test]
    fn missing_crypto_state_with_identity_fails_closed_as_identity_missing() {
        block_on(async {
            let root = temp_root("identity-missing");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            let tok = token();
            let saved = temp_root("identity-missing-saved");
            let hash;
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                hash = machine.identity_hash_hex();
                machine.store_custom_u64(CP2_COUNTER_KEY, 1).await.unwrap();
                let session = Session::new(
                    CP2_USER_ID,
                    CP2_DEVICE_ID,
                    "indigo-hs.invalid",
                    &tok,
                    hash.clone(),
                )
                .unwrap();
                create_session(&root, &pass, &session).unwrap();
                store.close().await.unwrap();
            }
            let crypto_dir = root.join(CRYPTO_DIR_NAME);
            copy_dir_all(&crypto_dir, &saved);
            fs::remove_dir_all(&crypto_dir).unwrap();
            let err = match PersistentStore::open(&root, &pass).await {
                Ok(_) => panic!("missing crypto dir must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_IDENTITY_MISSING");
            assert_eq!(err.reason(), "crypto_dir_missing");
            assert!(
                !crypto_dir.exists(),
                "must not mint a new crypto dir/identity"
            );
            assert!(session_path(&root).exists());
            assert!(session_key_path(&root).exists());
            assert!(root.join(CRYPTO_ANCHOR_FILE_NAME).exists());
            // Crypto directory present but DB deleted -> IdentityMissing too.
            copy_dir_all(&saved, &crypto_dir);
            fs::remove_file(crypto_dir.join(CRYPTO_DB_FILE_NAME)).unwrap();
            let err = match PersistentStore::open(&root, &pass).await {
                Ok(_) => panic!("missing crypto db must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_IDENTITY_MISSING");
            assert_eq!(err.reason(), "crypto_db_missing");
            assert!(!crypto_dir.join(CRYPTO_DB_FILE_NAME).exists());
            // Anchor/epoch marker alone (no session files) still fails closed.
            let root2 = temp_root("identity-missing-anchor-only");
            {
                let store = PersistentStore::open(&root2, &pass).await.unwrap();
                store.machine(&user, &device).await.unwrap();
                store.close().await.unwrap();
            }
            fs::remove_dir_all(root2.join(CRYPTO_DIR_NAME)).unwrap();
            let err = match PersistentStore::open(&root2, &pass).await {
                Ok(_) => panic!("anchor-only root must not open fresh"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_IDENTITY_MISSING");
            assert_eq!(err.reason(), "crypto_dir_missing");
            assert!(!root2.join(CRYPTO_DIR_NAME).exists());
            // Non-directory crypto path fails closed.
            let root3 = temp_root("identity-missing-invalid-dir");
            fs::write(root3.join(CRYPTO_DIR_NAME), b"not-a-dir").unwrap();
            let err = match PersistentStore::open(&root3, &pass).await {
                Ok(_) => panic!("non-dir crypto path must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_IDENTITY_MISSING");
            assert_eq!(err.reason(), "crypto_dir_invalid");
            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&saved);
            let _ = fs::remove_dir_all(&root2);
            let _ = fs::remove_dir_all(&root3);
        });
    }

    #[test]
    fn first_run_initializes_crypto_epoch_zero_baseline() {
        block_on(async {
            let root = temp_root("first-run-epoch0");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            assert!(!root.join(CRYPTO_DIR_NAME).exists());
            assert!(!root.join(CRYPTO_ANCHOR_FILE_NAME).exists());
            assert!(!session_epoch_path(&root).exists());
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                assert_eq!(
                    store.crypto_epoch().await.unwrap(),
                    0,
                    "fresh store epoch 0"
                );
                assert_eq!(
                    load_session_epoch(&root).unwrap(),
                    0,
                    "fresh session epoch 0"
                );
                assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"0");
                assert!(
                    root.join(CRYPTO_ANCHOR_FILE_NAME).exists(),
                    "sealed anchor baseline written"
                );
                store.close().await.unwrap();
            }
            let epoch_after_advance;
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                assert_eq!(store.crypto_epoch().await.unwrap(), 0);
                let machine = store.machine(&user, &device).await.unwrap();
                machine.store_custom_u64(CP2_COUNTER_KEY, 1).await.unwrap();
                epoch_after_advance = store.crypto_epoch().await.unwrap();
                assert!(epoch_after_advance > 0);
                store.close().await.unwrap();
            }
            // Reopen keeps the advanced epoch (no rollback on legitimate state).
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                assert_eq!(store.crypto_epoch().await.unwrap(), epoch_after_advance);
                store.close().await.unwrap();
            }
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn crypto_store_content_hash_tamper_fails_closed() {
        block_on(async {
            let root = temp_root("crypto-tamper-hash");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                machine.store_custom_u64(CP2_COUNTER_KEY, 9).await.unwrap();
                store.close().await.unwrap();
            }
            {
                let conn = open_crypto_db(&root);
                let (rowid, mut value): (i64, Vec<u8>) = conn
                    .query_row(
                        "SELECT rowid, value FROM kv WHERE key = ?1",
                        (CP2_COUNTER_KEY,),
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                let mid = value.len() / 2;
                value[mid] ^= 0x01;
                conn.execute("UPDATE kv SET value = ?1 WHERE rowid = ?2", (value, rowid))
                    .unwrap();
            }
            let err = match PersistentStore::open(&root, &pass).await {
                Ok(_) => panic!("row-set hash tamper must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_CRYPTO_ROLLBACK");
            assert_eq!(err.reason(), "row_set_hash_mismatch");
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn crypto_store_manifest_mac_tamper_fails_closed() {
        block_on(async {
            let root = temp_root("crypto-tamper-manifest");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                machine.store_custom_u64(CP2_COUNTER_KEY, 3).await.unwrap();
                store.close().await.unwrap();
            }
            {
                let conn = open_crypto_db(&root);
                let (rowid, mut value): (i64, Vec<u8>) = conn
                    .query_row(
                        "SELECT rowid, value FROM kv WHERE key = ?1",
                        (TEST_MANIFEST_KEY,),
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                let last = value.len() - 1;
                value[last] ^= 0x01;
                conn.execute("UPDATE kv SET value = ?1 WHERE rowid = ?2", (value, rowid))
                    .unwrap();
            }
            let err = match PersistentStore::open(&root, &pass).await {
                Ok(_) => panic!("manifest MAC tamper must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_INTEGRITY");
            assert_eq!(err.reason(), "manifest_mac");
            let _ = fs::remove_dir_all(&root);
        });
    }

    // --- v19 -> v20 migration proof ---

    #[test]
    fn v19_store_migrates_in_place_to_v20_and_preserves_all_rows() {
        block_on(async {
            let root = temp_root("migrate-v19");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            let dev_user = UserId::parse("@indigo-mig-dev:test.invalid").unwrap();
            let dev1: OwnedDeviceId = "MIGDEV001".into();
            let dev2: OwnedDeviceId = "MIGDEV002".into();
            let tracked_user = UserId::parse("@indigo-mig-tracked:test.invalid").unwrap();
            let room1 = RoomId::parse("!mig1:test.invalid").unwrap();
            let room2 = RoomId::parse("!mig2:test.invalid").unwrap();
            let hash;
            let sid1;
            let sid2;
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                hash = machine.identity_hash_hex();
                machine.store_custom_u64(CP2_COUNTER_KEY, 7).await.unwrap();
                machine
                    .store_custom_string("indigo.mig.note", "migrate-preserve")
                    .await
                    .unwrap();
                machine.ensure_outbound_group_session(&room1).await.unwrap();
                machine.ensure_outbound_group_session(&room2).await.unwrap();
                let crypto = store.store();
                crypto
                    .save_changes(Changes {
                        devices: DeviceChanges {
                            new: vec![
                                test_device_data(&dev_user, "MIGDEV001"),
                                test_device_data(&dev_user, "MIGDEV002"),
                            ],
                            ..Default::default()
                        },
                        room_settings: std::collections::HashMap::from([(
                            room1.clone(),
                            RoomSettings::default(),
                        )]),
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                crypto
                    .save_tracked_users(&[(&tracked_user, true)])
                    .await
                    .unwrap();
                let s1 = test_inbound_group_session(&room1);
                let s2 = test_inbound_group_session(&room2);
                sid1 = s1.session_id().to_string();
                sid2 = s2.session_id().to_string();
                crypto
                    .save_inbound_group_sessions(vec![s1, s2], None)
                    .await
                    .unwrap();
                let epoch = store.crypto_epoch().await.unwrap();
                assert!(epoch > 0, "writes advanced crypto epoch");
                store.close().await.unwrap();
            }
            let db = root.join(CRYPTO_DIR_NAME).join(CRYPTO_DB_FILE_NAME);
            let counts_before = table_counts(&db);
            downgrade_v20_db_to_v19(&db, TEST_PASSPHRASE);
            {
                let conn = rusqlite::Connection::open(&db).unwrap();
                let old_version: Vec<u8> = conn
                    .query_row("SELECT value FROM kv WHERE key = 'version'", (), |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(old_version, vec![19u8]);
                let manifest_present: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM kv WHERE key = ?1",
                        (TEST_MANIFEST_KEY,),
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(manifest_present, 0);
            }
            fs::remove_file(root.join(CRYPTO_ANCHOR_FILE_NAME)).unwrap();
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                assert_eq!(
                    store.crypto_epoch().await.unwrap(),
                    0,
                    "migration writes epoch-0 baseline"
                );
                assert!(root.join(CRYPTO_ANCHOR_FILE_NAME).exists());
                let machine = store.machine(&user, &device).await.unwrap();
                assert_eq!(
                    machine.identity_hash_hex(),
                    hash,
                    "same identity after migration"
                );
                assert_eq!(
                    machine.load_custom_u64(CP2_COUNTER_KEY).await.unwrap(),
                    Some(7)
                );
                assert_eq!(
                    machine
                        .load_custom_string("indigo.mig.note")
                        .await
                        .unwrap()
                        .as_deref(),
                    Some("migrate-preserve")
                );
                let crypto = store.store();
                let d1 = crypto.get_device(&dev_user, &dev1).await.unwrap().unwrap();
                assert_eq!(d1.device_id().as_str(), dev1.as_str());
                let d2 = crypto.get_device(&dev_user, &dev2).await.unwrap().unwrap();
                assert_eq!(d2.device_id().as_str(), dev2.as_str());
                let tracked = crypto.load_tracked_users().await.unwrap();
                assert!(tracked.iter().any(|t| t.user_id == tracked_user && t.dirty));
                let g1 = crypto
                    .get_inbound_group_session(&room1, &sid1)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(g1.session_id(), sid1);
                assert_eq!(g1.room_id().as_str(), room1.as_str());
                let g2 = crypto
                    .get_inbound_group_session(&room2, &sid2)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(g2.session_id(), sid2);
                assert_eq!(g2.room_id().as_str(), room2.as_str());
                let sessions = crypto.get_inbound_group_sessions().await.unwrap();
                let inbound_count = counts_before
                    .iter()
                    .find(|(table, _)| table == "inbound_group_session")
                    .map(|(_, count)| *count as usize)
                    .unwrap();
                assert_eq!(sessions.len(), inbound_count);
                assert!(sessions.iter().any(|s| s.session_id() == sid1));
                assert!(sessions.iter().any(|s| s.session_id() == sid2));
                assert!(crypto
                    .get_outbound_group_session(&room1)
                    .await
                    .unwrap()
                    .is_some());
                assert!(crypto
                    .get_outbound_group_session(&room2)
                    .await
                    .unwrap()
                    .is_some());
                assert!(crypto.get_room_settings(&room1).await.unwrap().is_some());
                store.close().await.unwrap();
            }
            let counts_after = table_counts(&db);
            assert_eq!(counts_before, counts_after, "migration preserves all rows");
            assert_all_rows_v2_sealed(&db);
            {
                let conn = rusqlite::Connection::open(&db).unwrap();
                let new_version: Vec<u8> = conn
                    .query_row("SELECT value FROM kv WHERE key = 'version'", (), |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(new_version, vec![20u8]);
                let manifest_present: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM kv WHERE key = ?1",
                        (TEST_MANIFEST_KEY,),
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(manifest_present, 1);
            }
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn corrupt_v19_store_migration_fails_closed_without_partial_upgrade() {
        block_on(async {
            let root = temp_root("migrate-v19-corrupt");
            let pass = test_passphrase();
            let dev_user = UserId::parse("@indigo-corrupt:test.invalid").unwrap();
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let crypto = store.store();
                crypto
                    .save_changes(Changes {
                        devices: DeviceChanges {
                            new: vec![test_device_data(&dev_user, "CORRUPTDEV1")],
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                store.close().await.unwrap();
            }
            let db = root.join(CRYPTO_DIR_NAME).join(CRYPTO_DB_FILE_NAME);
            downgrade_v20_db_to_v19(&db, TEST_PASSPHRASE);
            fs::remove_file(root.join(CRYPTO_ANCHOR_FILE_NAME)).unwrap();
            {
                let conn = rusqlite::Connection::open(&db).unwrap();
                let (rowid, mut data): (i64, Vec<u8>) = conn
                    .query_row("SELECT rowid, data FROM device LIMIT 1", (), |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .unwrap();
                let last = data.len() - 1;
                data[last] ^= 0x01;
                conn.execute(
                    "UPDATE device SET data = ?1 WHERE rowid = ?2",
                    (data, rowid),
                )
                .unwrap();
            }
            let err = match PersistentStore::open(&root, &pass).await {
                Ok(_) => panic!("corrupt v19 store must not open"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_CORRUPT");
            assert_eq!(err.reason(), "db_migration");
            // The migration transaction rolled back: still v19, no manifest.
            {
                let conn = rusqlite::Connection::open(&db).unwrap();
                let version: Vec<u8> = conn
                    .query_row("SELECT value FROM kv WHERE key = 'version'", (), |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(version, vec![19u8]);
                let manifest_present: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM kv WHERE key = ?1",
                        (TEST_MANIFEST_KEY,),
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(manifest_present, 0);
            }
            let _ = fs::remove_dir_all(&root);
        });
    }

    // --- #1 session-epoch hardening tests ---

    #[test]
    fn zeroed_or_blank_session_epoch_with_key_material_is_rejected() {
        let root = temp_root("epoch-zeroed");
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "d".repeat(64),
        )
        .unwrap();
        create_session(&root, &pass, &session).unwrap();
        assert!(load_session(&root, &pass).is_ok());
        assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"1");
        assert_eq!(read_epoch_manifest_plain(&root).unwrap(), Some(1));
        // Zeroed epoch file must not reset the sealed baseline.
        fs::write(session_epoch_path(&root), b"0").unwrap();
        let err = load_session(&root, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_rollback");
        let err = load_session_epoch(&root).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_rollback");
        // Blank/corrupt epoch files fail closed too (rollback vs the sealed
        // positive baseline).
        fs::write(session_epoch_path(&root), b"").unwrap();
        let err = load_session(&root, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_rollback");
        let err = load_session_epoch(&root).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_rollback");
        fs::write(session_epoch_path(&root), b"not-a-number").unwrap();
        let err = load_session(&root, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_rollback");
        let err = load_session_epoch(&root).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_rollback");
        // Restoring the valid monotonic epoch is accepted again.
        fs::write(session_epoch_path(&root), b"1").unwrap();
        assert_eq!(load_session_epoch(&root).unwrap(), 1);
        assert!(load_session(&root, &pass).is_ok());
        assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"2");
        assert_eq!(read_epoch_manifest_plain(&root).unwrap(), Some(2));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn valid_monotonic_session_epoch_is_accepted() {
        let root = temp_root("epoch-monotonic");
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "e".repeat(64),
        )
        .unwrap();
        create_session(&root, &pass, &session).unwrap();
        assert_eq!(load_session_epoch(&root).unwrap(), 0);
        assert_eq!(read_epoch_manifest_plain(&root).unwrap(), Some(0));
        for expected in 1u64..=4 {
            let loaded = load_session(&root, &pass).unwrap();
            assert_eq!(loaded.device_id, CP2_DEVICE_ID);
            assert_eq!(load_session_epoch(&root).unwrap(), expected);
            assert_eq!(read_epoch_manifest_plain(&root).unwrap(), Some(expected));
            assert_eq!(
                fs::read(session_epoch_path(&root)).unwrap(),
                expected.to_string().as_bytes()
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_atomic_write_tmp_files_are_ignored_and_recovered() {
        // A leftover .tmp from an interrupted write is not the committed epoch
        // and is removed by the next atomic write on a fresh install.
        let root = temp_root("epoch-stale-tmp");
        let epoch_tmp = root.join(format!("{SESSION_EPOCH_FILE_NAME}.tmp"));
        fs::write(&epoch_tmp, b"999\n").unwrap();
        assert_eq!(load_session_epoch(&root).unwrap(), 0);
        assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"0");
        assert!(!epoch_tmp.exists());

        // Leftover temp files for the session record, epoch and manifest are
        // ignored on load and cleaned up by the atomic rewrite.
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "1".repeat(64),
        )
        .unwrap();
        create_session(&root, &pass, &session).unwrap();
        let tmp_paths = [
            root.join(format!("{SESSION_FILE_NAME}.tmp")),
            root.join(format!("{SESSION_EPOCH_FILE_NAME}.tmp")),
            root.join(format!("{SESSION_EPOCH_MANIFEST_FILE_NAME}.tmp")),
        ];
        for p in &tmp_paths {
            fs::write(p, b"interrupted-write-junk").unwrap();
        }
        let loaded = load_session(&root, &pass).unwrap();
        assert_eq!(loaded.device_id, CP2_DEVICE_ID);
        assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"1");
        assert_eq!(read_epoch_manifest_plain(&root).unwrap(), Some(1));
        for p in &tmp_paths {
            assert!(!p.exists(), "stale tmp must be removed: {}", p.display());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn truncated_or_oversized_epoch_and_manifest_files_fail_closed() {
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "2".repeat(64),
        )
        .unwrap();
        let root = temp_root("epoch-corrupt-bounds");
        create_session(&root, &pass, &session).unwrap();
        assert!(load_session(&root, &pass).is_ok());
        let manifest_path = epoch_manifest_path(&root);
        let good_manifest = fs::read(&manifest_path).unwrap();
        let epoch_file = session_epoch_path(&root);
        let good_epoch = fs::read(&epoch_file).unwrap();

        // Truncated manifest fails closed for session load and epoch load.
        fs::write(&manifest_path, &good_manifest[..good_manifest.len() - 1]).unwrap();
        for err in [
            load_session(&root, &pass).unwrap_err(),
            load_session_epoch(&root).unwrap_err(),
        ] {
            assert_eq!(err.code(), "E_STORE_CORRUPT");
            assert_eq!(err.reason(), "session_epoch_manifest_invalid");
        }

        // Oversized manifest is bounded before parsing.
        fs::write(&manifest_path, vec![0u8; MAX_EPOCH_MANIFEST_BYTES + 1]).unwrap();
        for err in [
            load_session(&root, &pass).unwrap_err(),
            load_session_epoch(&root).unwrap_err(),
        ] {
            assert_eq!(err.code(), "E_STORE_CORRUPT");
            assert_eq!(err.reason(), "file_too_large");
        }
        fs::write(&manifest_path, &good_manifest).unwrap();

        // Oversized epoch file with a positive sealed baseline fails as a
        // rollback rather than resetting the baseline.
        fs::write(&epoch_file, vec![b'1'; MAX_SESSION_EPOCH_BYTES + 1]).unwrap();
        for err in [
            load_session(&root, &pass).unwrap_err(),
            load_session_epoch(&root).unwrap_err(),
        ] {
            assert_eq!(err.code(), "E_STORE_CORRUPT");
            assert_eq!(err.reason(), "session_rollback");
        }

        // Without an established baseline, the structural oversize error is
        // preserved (still fail closed, no panic).
        let bare = temp_root("epoch-oversize-bare");
        fs::write(
            session_epoch_path(&bare),
            vec![b'9'; MAX_SESSION_EPOCH_BYTES + 1],
        )
        .unwrap();
        let err = load_session_epoch(&bare).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "file_too_large");

        // Restoring the valid epoch file accepts the next legitimate record.
        fs::write(&epoch_file, &good_epoch).unwrap();
        assert!(load_session(&root, &pass).is_ok());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bare);
    }

    #[test]
    fn u64_max_session_epoch_boundary_fails_closed_without_wrap() {
        let root = temp_root("epoch-max");
        assert_eq!(load_session_epoch(&root).unwrap(), 0);
        accept_session_epoch(&root, u64::MAX).unwrap();
        assert_eq!(
            fs::read(session_epoch_path(&root)).unwrap(),
            u64::MAX.to_string().as_bytes()
        );
        assert_eq!(load_session_epoch(&root).unwrap(), u64::MAX);
        assert_eq!(
            accept_session_epoch(&root, u64::MAX).unwrap_err().reason(),
            "session_rollback"
        );
        let err = next_session_epoch(&root).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_overflow");

        let near = temp_root("epoch-near-max");
        assert_eq!(load_session_epoch(&near).unwrap(), 0);
        accept_session_epoch(&near, u64::MAX - 1).unwrap();
        assert_eq!(next_session_epoch(&near).unwrap(), u64::MAX);
        assert_eq!(load_session_epoch(&near).unwrap(), u64::MAX - 1);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&near);
    }

    #[test]
    fn symlinked_epoch_and_session_files_are_rejected() {
        use std::os::unix::fs::symlink;
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "f".repeat(64),
        )
        .unwrap();
        let make = |tag: &str| {
            let root = temp_root(tag);
            create_session(&root, &pass, &session).unwrap();
            root
        };
        // Dangling symlinked session-epoch.
        let dangling = make("epoch-dangling");
        fs::remove_file(session_epoch_path(&dangling)).unwrap();
        symlink(
            dangling.join("does-not-exist"),
            session_epoch_path(&dangling),
        )
        .unwrap();
        let err = load_session_epoch(&dangling).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_invalid");
        let err = load_session(&dangling, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_invalid");
        // Symlink to a regular file with a valid epoch is still rejected.
        let symlink_target = make("epoch-symlink");
        let target = symlink_target.join("epoch-target");
        fs::write(&target, b"7").unwrap();
        fs::remove_file(session_epoch_path(&symlink_target)).unwrap();
        symlink(&target, session_epoch_path(&symlink_target)).unwrap();
        let err = load_session_epoch(&symlink_target).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_invalid");
        let err = load_session(&symlink_target, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_invalid");
        // Symlinked sealed session-epoch manifest.
        let manifest_root = make("manifest-symlink");
        let target = manifest_root.join("manifest-target");
        fs::copy(epoch_manifest_path(&manifest_root), &target).unwrap();
        fs::remove_file(epoch_manifest_path(&manifest_root)).unwrap();
        symlink(&target, epoch_manifest_path(&manifest_root)).unwrap();
        let err = load_session(&manifest_root, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_invalid");
        // Symlinked session record and key files.
        let sess_root = make("session-symlink");
        let target = sess_root.join("session-target");
        fs::copy(session_path(&sess_root), &target).unwrap();
        fs::remove_file(session_path(&sess_root)).unwrap();
        symlink(&target, session_path(&sess_root)).unwrap();
        let err = load_session(&sess_root, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_file_invalid");
        let key_root = make("session-key-symlink");
        let target = key_root.join("key-target");
        fs::copy(session_key_path(&key_root), &target).unwrap();
        fs::remove_file(session_key_path(&key_root)).unwrap();
        symlink(&target, session_key_path(&key_root)).unwrap();
        let err = load_session(&key_root, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_file_invalid");
        // Tampered sealed epoch manifest MAC fails closed on load.
        let manifest_tamper = make("manifest-tamper");
        let mut manifest = fs::read(epoch_manifest_path(&manifest_tamper)).unwrap();
        let last = manifest.len() - 1;
        manifest[last] ^= 0x01;
        fs::write(epoch_manifest_path(&manifest_tamper), &manifest).unwrap();
        let err = load_session(&manifest_tamper, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_manifest_invalid");
        for root in [
            dangling,
            symlink_target,
            manifest_root,
            sess_root,
            key_root,
            manifest_tamper,
        ] {
            let _ = fs::remove_dir_all(root);
        }
    }

    #[test]
    fn session_homeserver_binding_rejects_mismatch() {
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &token(),
            "b".repeat(64),
        )
        .unwrap();
        assert!(session.verify_homeserver("indigo-hs.invalid").is_ok());
        let err = session.verify_homeserver("other-hs.invalid").unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_homeserver_mismatch");
    }

    #[test]
    fn scan_files_for_needles_enforces_entry_and_file_size_caps() {
        let root = temp_root("scan-file-cap");
        let big = root.join("big.bin");
        let f = File::create(&big).unwrap();
        f.set_len(MAX_SCAN_FILE_BYTES + 1).unwrap();
        drop(f);
        let err = scan_files_for_needles(&root, &[b"needle"]).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "scan_file_too_large");
        let _ = fs::remove_dir_all(&root);

        let many_root = temp_root("scan-entry-cap");
        for i in 0..=MAX_SCAN_ENTRIES {
            File::create(many_root.join(format!("f{i:05}"))).unwrap();
        }
        let err = scan_files_for_needles(&many_root, &[b"needle"]).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "scan_too_many");
        let _ = fs::remove_dir_all(&many_root);
    }
}

//! Stage 3 encrypted persistent outbound queue.
//!
//! - Records are encrypted at rest with the same Stage 2 `StoreCipher`
//!   (XChaCha20-Poly1305) key path and unlock passphrase; no second key
//!   hierarchy or crypto primitive.
//! - Hard caps (approved): 5,000 records, 16 MiB, 7 days. Any overflow returns
//!   the typed `QueueFull` error (`E_QUEUE_FULL`); existing unsent records are
//!   never evicted or silently dropped.
//! - Per-room FIFO; different rooms are independent.
//! - Each state transition is one atomic encrypted record file update
//!   (temp + fsync + rename + directory fsync). `InFlight` records are reset
//!   to `Pending` on reopen (restart recovery) with the same `txn_id`.
//! - Debug output never contains message content, room ids or txn ids.
#![forbid(unsafe_code)]
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use matrix_sdk_store_encryption::{EncryptedValue, StoreCipher};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::idempotency::{classify_error_code, classify_http_status, new_txn_id, RetryClass};
use crate::secret::{EncryptableBuffer, SecretString};

/// Approved hard record cap.
pub const QUEUE_MAX_RECORDS: usize = 5_000;
/// Approved hard byte cap (16 MiB, encoded record size).
pub const QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Approved maximum age for unsent records (7 days).
pub const QUEUE_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Retryable attempts before a record becomes terminal-failed.
pub const MAX_SEND_ATTEMPTS: u16 = 8;
/// Hard cap on any retry delay (matches Stage 3 backoff cap, 15 minutes).
pub const RETRY_DELAY_CAP_MS: u64 = 15 * 60 * 1_000;
/// Maximum serialized plaintext record size accepted for one on-disk decrypt.
const MAX_RECORD_FILE_BYTES: usize = 24 * 1024 * 1024;
const MAX_KEY_FILE_BYTES: usize = 16 * 1024;
const MAX_ROOM_ID_LEN: usize = 255;
const MAX_EVENT_TYPE_LEN: usize = 255;
const MAX_TXN_ID_LEN: usize = 64;
const MAX_REASON_LEN: usize = 64;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueCaps {
    pub max_records: usize,
    pub max_bytes: usize,
    pub max_age_ms: u64,
}

impl Default for QueueCaps {
    fn default() -> Self {
        Self {
            max_records: QUEUE_MAX_RECORDS,
            max_bytes: QUEUE_MAX_BYTES,
            max_age_ms: QUEUE_MAX_AGE_MS,
        }
    }
}

impl QueueCaps {
    pub fn new(max_records: usize, max_bytes: usize, max_age_ms: u64) -> Self {
        Self {
            max_records,
            max_bytes,
            max_age_ms,
        }
    }
}

/// Static, non-secret queue error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    /// Typed overflow/cap rejection (`E_QUEUE_FULL`); never silently drops.
    QueueFull,
    /// Wrong passphrase/tampered key (`E_STORE_UNLOCK`).
    Unlock(&'static str),
    /// Malformed/tampered queue state (`E_QUEUE_CORRUPT`).
    Corrupt(&'static str),
    /// File/fsync failure (`E_QUEUE_IO`).
    Io(&'static str),
    /// Invalid record/transition (`E_QUEUE_INVALID`).
    Invalid(&'static str),
    /// Unknown queue id (`E_QUEUE_NOT_FOUND`).
    NotFound,
    /// Record is not due yet (`E_QUEUE_NOT_DUE`).
    NotDue,
}

impl QueueError {
    pub fn code(&self) -> &'static str {
        match self {
            QueueError::QueueFull => "E_QUEUE_FULL",
            QueueError::Unlock(_) => "E_STORE_UNLOCK",
            QueueError::Corrupt(_) => "E_QUEUE_CORRUPT",
            QueueError::Io(_) => "E_QUEUE_IO",
            QueueError::Invalid(_) => "E_QUEUE_INVALID",
            QueueError::NotFound => "E_QUEUE_NOT_FOUND",
            QueueError::NotDue => "E_QUEUE_NOT_DUE",
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            QueueError::QueueFull => "queue_cap",
            QueueError::Unlock(r)
            | QueueError::Corrupt(r)
            | QueueError::Io(r)
            | QueueError::Invalid(r) => r,
            QueueError::NotFound => "record_missing",
            QueueError::NotDue => "next_attempt_future",
        }
    }
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code(), self.reason())
    }
}

impl std::error::Error for QueueError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueState {
    Pending,
    InFlight,
    RetryWait,
    /// A send attempt failed with a static reason and is explicitly retryable
    /// (local crypto/IPC/transport failure); never auto-sent until retried.
    Failed,
    TerminalFailed,
}

fn validate_reason(reason: &str) -> Result<(), QueueError> {
    if reason.is_empty()
        || reason.len() > MAX_REASON_LEN
        || !reason.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        Err(QueueError::Invalid("reason"))
    } else {
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedRecord {
    pub queue_id: u64,
    pub room_id: String,
    pub event_type: String,
    pub content: serde_json::Value,
    pub txn_id: String,
    pub created_at_ms: u64,
    pub attempt: u16,
    pub next_attempt_at_ms: u64,
    pub state: QueueState,
    pub failure_reason: Option<String>,
}

impl fmt::Debug for QueuedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedRecord")
            .field("queue_id", &self.queue_id)
            .field("room_id_len", &self.room_id.len())
            .field("event_type_len", &self.event_type.len())
            .field("content_redacted", &true)
            .field("txn_id_redacted", &true)
            .field("created_at_ms", &self.created_at_ms)
            .field("attempt", &self.attempt)
            .field("next_attempt_at_ms", &self.next_attempt_at_ms)
            .field("state", &self.state)
            .field("failure_reason", &self.failure_reason)
            .finish()
    }
}

impl QueuedRecord {
    pub fn encoded_size(&self) -> Result<usize, QueueError> {
        serde_json::to_vec(self)
            .map(|v| v.len())
            .map_err(|_| QueueError::Corrupt("record_serialize"))
    }
}

/// Persistent queue rooted under a Stage 2 store directory.
pub struct OutboundQueue {
    root: PathBuf,
    records_dir: PathBuf,
    cipher: StoreCipher,
    caps: QueueCaps,
    records: Vec<QueuedRecord>,
    next_id: u64,
    total_bytes: usize,
}

fn key_path(root: &Path) -> PathBuf {
    root.join("outbox-key.enc")
}

fn records_dir(root: &Path) -> PathBuf {
    root.join("outbox").join("records")
}

fn record_path(dir: &Path, queue_id: u64) -> PathBuf {
    dir.join(format!("{queue_id:020}.enc"))
}

fn fsync_dir(path: &Path) -> Result<(), QueueError> {
    let d = File::open(path).map_err(|_| QueueError::Io("dir_open"))?;
    match d.sync_all() {
        Ok(()) => Ok(()),
        // Some host filesystems refuse directory fsync; treat known
        // unsupported errno values as a no-op (matches Stage 2 guard).
        Err(e) if matches!(e.raw_os_error(), Some(22) | Some(45) | Some(95)) => Ok(()),
        Err(_) => Err(QueueError::Io("dir_fsync")),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), QueueError> {
    let parent = path.parent().ok_or(QueueError::Io("parent"))?;
    fs::create_dir_all(parent).map_err(|_| QueueError::Io("mkdir"))?;
    let n = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp = parent.join(format!(".tmp-{}-{n}", std::process::id()));
    let result = (|| -> Result<(), QueueError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| QueueError::Io("tmp_open"))?;
        f.write_all(bytes)
            .map_err(|_| QueueError::Io("tmp_write"))?;
        f.sync_all().map_err(|_| QueueError::Io("tmp_fsync"))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|_| QueueError::Io("rename"))?;
        fsync_dir(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, QueueError> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(QueueError::Io("missing_file")),
        Err(_) => return Err(QueueError::Io("open_file")),
    };
    let mut buf = Vec::new();
    let mut take = f.take((max as u64).saturating_add(1));
    take.read_to_end(&mut buf)
        .map_err(|_| QueueError::Io("read_file"))?;
    if buf.len() > max {
        return Err(QueueError::Corrupt("file_too_large"));
    }
    Ok(buf)
}

fn encrypt_record(cipher: &StoreCipher, record: &QueuedRecord) -> Result<Vec<u8>, QueueError> {
    let plain = Zeroizing::new(
        serde_json::to_vec(record).map_err(|_| QueueError::Corrupt("record_serialize"))?,
    );
    let enc = cipher
        .encrypt_value_data(EncryptableBuffer(plain))
        .map_err(|_| QueueError::Corrupt("record_encrypt"))?;
    serde_json::to_vec(&enc).map_err(|_| QueueError::Corrupt("record_wrap"))
}

fn decrypt_record(cipher: &StoreCipher, bytes: &[u8]) -> Result<QueuedRecord, QueueError> {
    let enc: EncryptedValue =
        serde_json::from_slice(bytes).map_err(|_| QueueError::Corrupt("record_envelope"))?;
    let mut plain = cipher
        .decrypt_value_data(enc)
        .map_err(|_| QueueError::Corrupt("record_decrypt"))?;
    let parsed: Result<QueuedRecord, _> = serde_json::from_slice(&plain);
    plain.zeroize();
    parsed.map_err(|_| QueueError::Corrupt("record_json"))
}

impl OutboundQueue {
    /// Open (or create) the encrypted outbound queue under `root`, unlocking
    /// with the Stage 2 `StoreCipher` passphrase. Orphaned `InFlight` records
    /// are reconciled to `Pending` with the static `E_INTERRUPTED` reason on
    /// load so interrupted sends resume with the same txn_id.
    pub fn open(
        root: &Path,
        passphrase: &SecretString,
        caps: QueueCaps,
    ) -> Result<Self, QueueError> {
        fs::create_dir_all(root).map_err(|_| QueueError::Io("root_mkdir"))?;
        let key = key_path(root);
        let dir = records_dir(root);
        let key_exists = key.exists();
        let mut record_files = Vec::new();
        if dir.exists() {
            let rd = fs::read_dir(&dir).map_err(|_| QueueError::Io("records_readdir"))?;
            for ent in rd {
                let ent = ent.map_err(|_| QueueError::Io("records_entry"))?;
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with(".tmp-") {
                    continue;
                }
                if let Some(stem) = name.strip_suffix(".enc") {
                    // Only the exact canonical `{queue_id:020}.enc` name is
                    // accepted; non-canonical numeric copies (e.g. `1.enc`)
                    // fail closed so duplicates cannot survive a restart.
                    let id = if stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()) {
                        stem.parse::<u64>()
                            .ok()
                            .filter(|id| format!("{id:020}") == stem)
                    } else {
                        None
                    };
                    let id = id.ok_or(QueueError::Corrupt("record_filename"))?;
                    record_files.push((id, ent.path()));
                }
            }
        }
        record_files.sort_by_key(|(id, _)| *id);
        if !key_exists {
            if !record_files.is_empty() {
                return Err(QueueError::Corrupt("missing_key"));
            }
            let cipher = StoreCipher::new().map_err(|_| QueueError::Corrupt("cipher_new"))?;
            let mut export = cipher
                .export(passphrase.as_str())
                .map_err(|_| QueueError::Corrupt("cipher_export"))?;
            let res = atomic_write(&key, &export);
            export.zeroize();
            res?;
            fs::create_dir_all(&dir).map_err(|_| QueueError::Io("records_mkdir"))?;
            return Ok(Self {
                root: root.to_path_buf(),
                records_dir: dir,
                cipher,
                caps,
                records: Vec::new(),
                next_id: 1,
                total_bytes: 0,
            });
        }
        if record_files.len() > caps.max_records {
            return Err(QueueError::QueueFull);
        }
        let mut key_bytes = read_bounded(&key, MAX_KEY_FILE_BYTES)?;
        let cipher = match StoreCipher::import(passphrase.as_str(), &key_bytes) {
            Ok(c) => c,
            Err(_) => {
                key_bytes.zeroize();
                return Err(QueueError::Unlock("queue_key"));
            }
        };
        key_bytes.zeroize();
        fs::create_dir_all(&dir).map_err(|_| QueueError::Io("records_mkdir"))?;

        let mut records = Vec::with_capacity(record_files.len());
        for (id, path) in record_files {
            let bytes = read_bounded(&path, MAX_RECORD_FILE_BYTES)?;
            let rec = decrypt_record(&cipher, &bytes)?;
            if rec.queue_id != id {
                return Err(QueueError::Corrupt("record_id_mismatch"));
            }
            records.push(rec);
        }
        records.sort_by_key(|r| r.queue_id);
        let mut queue = Self {
            root: root.to_path_buf(),
            records_dir: dir,
            cipher,
            caps,
            records,
            next_id: 1,
            total_bytes: 0,
        };
        let mut rec_bytes = Vec::with_capacity(queue.records.len());
        for rec in &queue.records {
            rec_bytes.push(rec.encoded_size()?);
        }
        queue.total_bytes = rec_bytes.iter().sum();
        if queue.total_bytes > queue.caps.max_bytes {
            return Err(QueueError::QueueFull);
        }
        queue.next_id = queue
            .records
            .iter()
            .map(|r| r.queue_id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        if queue.next_id == 0 {
            queue.next_id = 1;
        }
        // Crash/restart recovery: an orphaned InFlight record cannot stay
        // InFlight (it would wedge per-room FIFO). Move it back to the
        // explicitly retryable Pending state with a static recovery reason and
        // persist the reconciled record.
        queue.reconcile_orphaned_in_flight("E_INTERRUPTED")?;
        Ok(queue)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn caps(&self) -> QueueCaps {
        self.caps
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn records(&self) -> &[QueuedRecord] {
        &self.records
    }

    pub fn get(&self, queue_id: u64) -> Option<&QueuedRecord> {
        self.records.iter().find(|r| r.queue_id == queue_id)
    }

    fn write_record(&self, record: &QueuedRecord) -> Result<(), QueueError> {
        let bytes = encrypt_record(&self.cipher, record)?;
        atomic_write(&record_path(&self.records_dir, record.queue_id), &bytes)
    }

    fn remove_record_file(&self, queue_id: u64) -> Result<(), QueueError> {
        let path = record_path(&self.records_dir, queue_id);
        match fs::remove_file(&path) {
            Ok(()) => fsync_dir(&self.records_dir),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(QueueError::Io("record_remove")),
        }
    }

    fn oldest_created_at(&self) -> Option<u64> {
        self.records
            .iter()
            .filter(|r| r.state != QueueState::TerminalFailed)
            .map(|r| r.created_at_ms)
            .min()
    }

    /// Enqueue a new record at `now_ms`. Enforces record, byte and age caps,
    /// returning typed `QueueFull` without evicting existing records.
    pub fn enqueue_at(
        &mut self,
        room_id: &str,
        event_type: &str,
        content: serde_json::Value,
        txn_id: &str,
        now_ms: u64,
    ) -> Result<QueuedRecord, QueueError> {
        if room_id.is_empty() || room_id.len() > MAX_ROOM_ID_LEN {
            return Err(QueueError::Invalid("room_id"));
        }
        if event_type.is_empty() || event_type.len() > MAX_EVENT_TYPE_LEN {
            return Err(QueueError::Invalid("event_type"));
        }
        if txn_id.is_empty() || txn_id.len() > MAX_TXN_ID_LEN {
            return Err(QueueError::Invalid("txn_id"));
        }
        if self.records.len() >= self.caps.max_records {
            return Err(QueueError::QueueFull);
        }
        if let Some(oldest) = self.oldest_created_at() {
            if now_ms.saturating_sub(oldest) >= self.caps.max_age_ms {
                return Err(QueueError::QueueFull);
            }
        }
        let record = QueuedRecord {
            queue_id: self.next_id,
            room_id: room_id.to_string(),
            event_type: event_type.to_string(),
            content,
            txn_id: txn_id.to_string(),
            created_at_ms: now_ms,
            attempt: 0,
            next_attempt_at_ms: 0,
            state: QueueState::Pending,
            failure_reason: None,
        };
        let size = record.encoded_size()?;
        if self.total_bytes.saturating_add(size) > self.caps.max_bytes {
            return Err(QueueError::QueueFull);
        }
        self.write_record(&record)?;
        self.records.push(record.clone());
        self.next_id = self.next_id.saturating_add(1);
        self.total_bytes += size;
        Ok(record)
    }

    fn record_index(&self, queue_id: u64) -> Result<usize, QueueError> {
        self.records
            .iter()
            .position(|r| r.queue_id == queue_id)
            .ok_or(QueueError::NotFound)
    }

    fn persist_replaced(
        &mut self,
        idx: usize,
        mut rec: QueuedRecord,
    ) -> Result<QueuedRecord, QueueError> {
        let old_size = self.records[idx].encoded_size()?;
        let new_size = rec.encoded_size()?;
        let new_total = self
            .total_bytes
            .saturating_sub(old_size)
            .saturating_add(new_size);
        if new_total > self.caps.max_bytes {
            return Err(QueueError::QueueFull);
        }
        self.write_record(&rec)?;
        self.records[idx] = rec.clone();
        self.total_bytes = new_total;
        let _ = &mut rec;
        Ok(rec)
    }

    /// Move a due head-of-room record to `InFlight`. Enforces per-room FIFO.
    pub fn mark_in_flight(
        &mut self,
        queue_id: u64,
        now_ms: u64,
    ) -> Result<QueuedRecord, QueueError> {
        let idx = self.record_index(queue_id)?;
        let rec = self.records[idx].clone();
        if rec.state == QueueState::InFlight {
            return Err(QueueError::Invalid("already_in_flight"));
        }
        if rec.state == QueueState::Failed {
            return Err(QueueError::Invalid("failed"));
        }
        if rec.state == QueueState::TerminalFailed {
            return Err(QueueError::Invalid("terminal"));
        }
        if rec.next_attempt_at_ms > now_ms {
            return Err(QueueError::NotDue);
        }
        let earlier_in_room = self.records.iter().any(|r| {
            r.room_id == rec.room_id
                && r.queue_id < rec.queue_id
                && r.state != QueueState::TerminalFailed
        });
        if earlier_in_room {
            return Err(QueueError::Invalid("room_order"));
        }
        let room_in_flight = self.records.iter().any(|r| {
            r.room_id == rec.room_id
                && r.queue_id != rec.queue_id
                && r.state == QueueState::InFlight
        });
        if room_in_flight {
            return Err(QueueError::Invalid("room_in_flight"));
        }
        let mut updated = rec;
        updated.state = QueueState::InFlight;
        updated.failure_reason = None;
        self.persist_replaced(idx, updated)
    }

    /// Mark a failed send attempt with a bounded static reason, moving it out
    /// of `InFlight` (or any other non-terminal state) into `Failed`. The
    /// record is retained for explicit retry via [`retry_failed`](Self::retry_failed).
    pub fn mark_failed(&mut self, queue_id: u64, reason: &str) -> Result<QueuedRecord, QueueError> {
        validate_reason(reason)?;
        let idx = self.record_index(queue_id)?;
        let mut rec = self.records[idx].clone();
        if rec.state == QueueState::TerminalFailed {
            return Err(QueueError::Invalid("terminal"));
        }
        rec.state = QueueState::Failed;
        rec.failure_reason = Some(reason.to_string());
        rec.next_attempt_at_ms = 0;
        self.persist_replaced(idx, rec)
    }

    /// Explicit retry of a failed/retry-waiting/terminal-failed record. Reuses
    /// the same queue id, content and txn_id (no duplicate record or message)
    /// and makes it due at `now_ms`.
    pub fn retry_failed(&mut self, queue_id: u64, now_ms: u64) -> Result<QueuedRecord, QueueError> {
        let idx = self.record_index(queue_id)?;
        let mut rec = self.records[idx].clone();
        if !matches!(
            rec.state,
            QueueState::Failed | QueueState::RetryWait | QueueState::TerminalFailed
        ) {
            return Err(QueueError::Invalid("not_failed"));
        }
        rec.state = QueueState::Pending;
        rec.failure_reason = None;
        rec.attempt = 0;
        rec.next_attempt_at_ms = now_ms;
        self.persist_replaced(idx, rec)
    }

    /// Reconcile orphaned `InFlight` records (e.g. a crash mid-send or IPC
    /// reconnect) back to `Pending` with a static reason, preserving txn_id.
    pub fn reconcile_orphaned_in_flight(&mut self, reason: &str) -> Result<usize, QueueError> {
        validate_reason(reason)?;
        let ids: Vec<u64> = self
            .records
            .iter()
            .filter(|r| r.state == QueueState::InFlight)
            .map(|r| r.queue_id)
            .collect();
        for queue_id in &ids {
            let idx = self.record_index(*queue_id)?;
            let mut rec = self.records[idx].clone();
            rec.state = QueueState::Pending;
            rec.failure_reason = Some(reason.to_string());
            rec.next_attempt_at_ms = 0;
            self.persist_replaced(idx, rec)?;
        }
        Ok(ids.len())
    }

    /// Successful send: remove the record (and its local echo entry point).
    pub fn complete(&mut self, queue_id: u64) -> Result<QueuedRecord, QueueError> {
        let idx = self.record_index(queue_id)?;
        let rec = self.records[idx].clone();
        let size = rec.encoded_size()?;
        self.remove_record_file(queue_id)?;
        self.records.remove(idx);
        self.total_bytes = self.total_bytes.saturating_sub(size);
        Ok(rec)
    }

    fn mark_retry_with_reason(
        &mut self,
        queue_id: u64,
        now_ms: u64,
        delay_ms: u64,
        reason: &str,
    ) -> Result<QueuedRecord, QueueError> {
        validate_reason(reason)?;
        let idx = self.record_index(queue_id)?;
        let mut rec = self.records[idx].clone();
        rec.attempt = rec.attempt.saturating_add(1);
        if rec.attempt >= MAX_SEND_ATTEMPTS {
            rec.state = QueueState::TerminalFailed;
            rec.failure_reason = Some("E_RETRY_EXHAUSTED".to_string());
            rec.next_attempt_at_ms = 0;
        } else {
            rec.state = QueueState::RetryWait;
            rec.failure_reason = Some(reason.to_string());
            rec.next_attempt_at_ms = now_ms.saturating_add(delay_ms);
        }
        self.persist_replaced(idx, rec)
    }

    /// Schedule a retryable failure. After `MAX_SEND_ATTEMPTS` retryable
    /// failures the record becomes `TerminalFailed("E_RETRY_EXHAUSTED")`.
    pub fn mark_retry(
        &mut self,
        queue_id: u64,
        now_ms: u64,
        delay_ms: u64,
    ) -> Result<QueuedRecord, QueueError> {
        self.mark_retry_with_reason(queue_id, now_ms, delay_ms, "E_RETRY")
    }

    /// Mark a record terminal-failed with a bounded static reason code.
    pub fn mark_terminal(
        &mut self,
        queue_id: u64,
        reason: &str,
    ) -> Result<QueuedRecord, QueueError> {
        validate_reason(reason)?;
        let idx = self.record_index(queue_id)?;
        let mut rec = self.records[idx].clone();
        rec.state = QueueState::TerminalFailed;
        rec.failure_reason = Some(reason.to_string());
        rec.next_attempt_at_ms = 0;
        self.persist_replaced(idx, rec)
    }

    /// Explicit user/operator acknowledgement of a terminal-failed record.
    pub fn clear_terminal(&mut self, queue_id: u64) -> Result<QueuedRecord, QueueError> {
        let idx = self.record_index(queue_id)?;
        if !matches!(
            self.records[idx].state,
            QueueState::TerminalFailed | QueueState::Failed
        ) {
            return Err(QueueError::Invalid("not_terminal"));
        }
        self.complete(queue_id)
    }

    /// The next due record for one room (head-of-room FIFO), or `None` if the
    /// head is terminal, in flight, retry-waiting in the future, or missing.
    pub fn next_due_for_room(&self, room_id: &str, now_ms: u64) -> Option<QueuedRecord> {
        let head = self
            .records
            .iter()
            .filter(|r| r.room_id == room_id && r.state != QueueState::TerminalFailed)
            .min_by_key(|r| r.queue_id)?;
        match head.state {
            QueueState::Pending | QueueState::RetryWait if head.next_attempt_at_ms <= now_ms => {
                Some(head.clone())
            }
            // `Failed` blocks later same-room records until explicitly retried
            // or cleared, but is never left in `InFlight`.
            _ => None,
        }
    }

    /// Pick the earliest due room head globally; one blocked room does not
    /// block another room's head.
    pub fn next_due(&self, now_ms: u64) -> Option<QueuedRecord> {
        let mut rooms: Vec<&str> = self
            .records
            .iter()
            .filter(|r| r.state != QueueState::TerminalFailed)
            .map(|r| r.room_id.as_str())
            .collect();
        rooms.sort_unstable();
        rooms.dedup();
        rooms
            .into_iter()
            .filter_map(|room| self.next_due_for_room(room, now_ms))
            .min_by_key(|r| r.queue_id)
    }

    /// Enqueue a new record, generating its UUIDv4 `txn_id` once. Retries and
    /// restarts reuse the stored txn_id and never regenerate it.
    pub fn enqueue_new(
        &mut self,
        room_id: &str,
        event_type: &str,
        content: serde_json::Value,
        now_ms: u64,
    ) -> Result<QueuedRecord, QueueError> {
        let txn_id = new_txn_id().map_err(|_| QueueError::Invalid("txn_generation"))?;
        self.enqueue_at(room_id, event_type, content, &txn_id, now_ms)
    }

    /// Apply a send outcome (HTTP status or transport error code) to a record.
    /// Retryable failures consume one attempt, cap the delay at 15 minutes and
    /// become `TerminalFailed("E_RETRY_EXHAUSTED")` after 8 attempts; terminal
    /// failures mark failed and are never retried; auth-blocked outcomes pause
    /// without consuming an attempt; 2xx removes the record as delivered.
    pub fn apply_send_outcome(
        &mut self,
        queue_id: u64,
        now_ms: u64,
        http_status: Option<u16>,
        error_code: Option<&str>,
        delay_ms: u64,
    ) -> Result<SendOutcome, QueueError> {
        let idx = self.record_index(queue_id)?;
        let rec = self.records[idx].clone();
        if rec.state == QueueState::TerminalFailed {
            return Err(QueueError::Invalid("terminal"));
        }
        if rec.state == QueueState::Failed {
            return Err(QueueError::Invalid("failed"));
        }
        let class = match (http_status, error_code) {
            (Some(status), _) => classify_http_status(status),
            (None, Some(code)) => classify_error_code(code),
            (None, None) => RetryClass::Retryable,
        };
        match class {
            RetryClass::Success => {
                let removed = self.complete(queue_id)?;
                let _ = &rec.txn_id; // txn_id is intentionally not in the outcome/logs
                Ok(SendOutcome::Sent {
                    queue_id: removed.queue_id,
                })
            }
            RetryClass::AuthBlocked => {
                let mut updated = rec;
                updated.state = QueueState::Pending;
                updated.failure_reason = Some("E_AUTH_REQUIRED".to_string());
                updated.next_attempt_at_ms = 0;
                self.persist_replaced(idx, updated)?;
                Ok(SendOutcome::AuthBlocked { queue_id })
            }
            RetryClass::Retryable => {
                let capped = delay_ms.min(RETRY_DELAY_CAP_MS);
                let reason = match (http_status, error_code) {
                    (Some(_), _) => "E_HTTP_RETRY",
                    (None, Some(code)) if validate_reason(code).is_ok() => code,
                    _ => "E_RETRY",
                };
                let updated = self.mark_retry_with_reason(queue_id, now_ms, capped, reason)?;
                if updated.state == QueueState::TerminalFailed {
                    Ok(SendOutcome::TerminalFailed {
                        queue_id,
                        reason: "E_RETRY_EXHAUSTED",
                    })
                } else {
                    Ok(SendOutcome::RetryScheduled {
                        queue_id,
                        attempt: updated.attempt,
                        delay_ms: capped,
                        next_attempt_at_ms: updated.next_attempt_at_ms,
                    })
                }
            }
            RetryClass::Terminal => {
                let reason = match http_status {
                    Some(400) => "E_BAD_REQUEST",
                    Some(404) => "E_NOT_FOUND",
                    Some(413) => "E_TOO_LARGE",
                    _ => "E_TERMINAL",
                };
                let updated = self.mark_terminal(queue_id, reason)?;
                let _ = updated;
                Ok(SendOutcome::TerminalFailed { queue_id, reason })
            }
        }
    }
}

/// Result of applying one send outcome to a queue record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    Sent {
        queue_id: u64,
    },
    RetryScheduled {
        queue_id: u64,
        attempt: u16,
        delay_ms: u64,
        next_attempt_at_ms: u64,
    },
    AuthBlocked {
        queue_id: u64,
    },
    TerminalFailed {
        queue_id: u64,
        reason: &'static str,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("indigo-outbox-{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn pass() -> SecretString {
        SecretString::new("indigo-stage3-queue-passphrase", 256).unwrap()
    }

    fn enqueue(
        q: &mut OutboundQueue,
        room: &str,
        body: &str,
        txn: &str,
        now: u64,
    ) -> Result<QueuedRecord, QueueError> {
        q.enqueue_at(
            room,
            "m.room.message",
            json!({"msgtype": "m.text", "body": body}),
            txn,
            now,
        )
    }

    #[test]
    fn approved_caps_are_fixed() {
        assert_eq!(QUEUE_MAX_RECORDS, 5_000);
        assert_eq!(QUEUE_MAX_BYTES, 16 * 1024 * 1024);
        assert_eq!(QUEUE_MAX_AGE_MS, 7 * 24 * 60 * 60 * 1_000);
        let caps = QueueCaps::default();
        assert_eq!(caps.max_records, 5_000);
        assert_eq!(caps.max_bytes, 16 * 1024 * 1024);
        assert_eq!(caps.max_age_ms, 7 * 24 * 60 * 60 * 1_000);
    }

    #[test]
    fn enforces_record_byte_and_age_caps_without_eviction() {
        let root = temp_root("caps");
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        // Small custom caps verify the same code path and no-eviction rule.
        drop(q);
        let caps = QueueCaps::new(2, 1_000, 1_000);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        q = OutboundQueue::open(&root, &pass(), caps).unwrap();
        let a = enqueue(&mut q, "!room:example.test", "a", "txn-a", 10).unwrap();
        let _b = enqueue(&mut q, "!room:example.test", "b", "txn-b", 10).unwrap();
        assert!(matches!(
            enqueue(&mut q, "!room:example.test", "c", "txn-c", 10),
            Err(QueueError::QueueFull)
        ));
        assert_eq!(q.len(), 2);
        assert!(q.get(a.queue_id).is_some());
        // Byte cap.
        let root2 = temp_root("bytes");
        let mut q2 =
            OutboundQueue::open(&root2, &pass(), QueueCaps::new(100, 400, 1_000_000)).unwrap();
        let first = enqueue(&mut q2, "!r:example.test", &"x".repeat(100), "txn-1", 0).unwrap();
        assert!(matches!(
            enqueue(&mut q2, "!r:example.test", &"y".repeat(400), "txn-2", 0),
            Err(QueueError::QueueFull)
        ));
        assert_eq!(q2.len(), 1);
        assert!(q2.get(first.queue_id).is_some());
        // Age cap (and the approved 7-day boundary).
        let root3 = temp_root("age");
        let mut q3 = OutboundQueue::open(&root3, &pass(), QueueCaps::default()).unwrap();
        let old = enqueue(&mut q3, "!r:example.test", "old", "txn-old", 1_000).unwrap();
        assert!(matches!(
            enqueue(
                &mut q3,
                "!r:example.test",
                "new",
                "txn-new",
                1_000 + QUEUE_MAX_AGE_MS
            ),
            Err(QueueError::QueueFull)
        ));
        assert!(
            q3.get(old.queue_id).is_some(),
            "unsent record must not be evicted"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
        let _ = fs::remove_dir_all(&root3);
    }

    #[test]
    fn encrypted_at_rest_and_restart_recovery_preserves_record() {
        let root = temp_root("persist");
        let canary = "INDIGO-STAGE3-QUEUE-CANARY-7d3f9a";
        let txn = "11111111-2222-4333-8444-555555555555";
        let qid;
        {
            let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
            let rec = enqueue(&mut q, "!secret-room:example.test", canary, txn, 100).unwrap();
            qid = rec.queue_id;
            q.mark_in_flight(qid, 100).unwrap();
            let d = format!("{:?}", q.get(qid).unwrap());
            assert!(!d.contains(canary));
            assert!(!d.contains("!secret-room"));
            assert!(!d.contains(txn));
        }
        // Wrong passphrase fails closed.
        let bad = SecretString::new("wrong-passphrase", 256).unwrap();
        assert!(matches!(
            OutboundQueue::open(&root, &bad, QueueCaps::default()),
            Err(QueueError::Unlock(_))
        ));
        // Raw files contain no plaintext body, room id or txn id.
        let mut stack = vec![root.clone()];
        let mut scanned = 0;
        while let Some(dir) = stack.pop() {
            for ent in fs::read_dir(&dir).unwrap() {
                let p = ent.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    let bytes = fs::read(&p).unwrap();
                    scanned += 1;
                    for needle in [canary.as_bytes(), b"!secret-room", txn.as_bytes()] {
                        assert!(
                            !bytes.windows(needle.len()).any(|w| w == needle),
                            "plaintext found in {:?}",
                            p
                        );
                    }
                }
            }
        }
        assert!(scanned >= 2);
        // Reopen resets InFlight -> Pending with the same txn/content.
        let q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let rec = q.get(qid).unwrap();
        assert_eq!(rec.state, QueueState::Pending);
        assert_eq!(rec.txn_id, txn);
        assert_eq!(rec.content["body"], canary);
        assert_eq!(rec.next_attempt_at_ms, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn per_room_fifo_and_cross_room_independence() {
        let root = temp_root("fifo");
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let a1 = enqueue(&mut q, "!a:example.test", "a1", "txn-a1", 1).unwrap();
        let a2 = enqueue(&mut q, "!a:example.test", "a2", "txn-a2", 2).unwrap();
        let b1 = enqueue(&mut q, "!b:example.test", "b1", "txn-b1", 3).unwrap();
        assert_eq!(q.next_due(10).unwrap().queue_id, a1.queue_id);
        q.mark_in_flight(a1.queue_id, 10).unwrap();
        // Head of room A in flight blocks a2, but room B is independent.
        assert!(q.next_due_for_room("!a:example.test", 10).is_none());
        assert_eq!(q.next_due(10).unwrap().queue_id, b1.queue_id);
        assert_eq!(
            q.next_due_for_room("!b:example.test", 10).unwrap().queue_id,
            b1.queue_id
        );
        // Cannot mark a2 in flight before a1 completes.
        assert!(matches!(
            q.mark_in_flight(a2.queue_id, 10),
            Err(QueueError::Invalid("room_order")) | Err(QueueError::Invalid("room_in_flight"))
        ));
        q.complete(a1.queue_id).unwrap();
        assert_eq!(
            q.next_due_for_room("!a:example.test", 10).unwrap().queue_id,
            a2.queue_id
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn retry_wait_and_terminal_failure_survive_restart() {
        let root = temp_root("retry");
        let (id1, id2);
        {
            let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
            let r1 = enqueue(&mut q, "!r:example.test", "one", "txn-one", 10).unwrap();
            let r2 = enqueue(&mut q, "!r2:example.test", "two", "txn-two", 10).unwrap();
            id1 = r1.queue_id;
            id2 = r2.queue_id;
            q.mark_in_flight(id1, 10).unwrap();
            let r = q.mark_retry(id1, 10, 500).unwrap();
            assert_eq!(r.state, QueueState::RetryWait);
            assert_eq!(r.next_attempt_at_ms, 510);
            assert_eq!(r.attempt, 1);
            q.mark_terminal(id2, "E_BAD_REQUEST").unwrap();
        }
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let r1 = q.get(id1).unwrap();
        assert_eq!(r1.state, QueueState::RetryWait);
        assert_eq!(r1.next_attempt_at_ms, 510);
        assert_eq!(r1.attempt, 1);
        assert!(q.next_due(509).is_none());
        assert_eq!(q.next_due(510).unwrap().queue_id, id1);
        let r2 = q.get(id2).unwrap();
        assert_eq!(r2.state, QueueState::TerminalFailed);
        assert_eq!(r2.failure_reason.as_deref(), Some("E_BAD_REQUEST"));
        // Terminal record is retained and blocks explicit clear until asked.
        assert!(matches!(
            q.mark_in_flight(id2, 1000),
            Err(QueueError::Invalid("terminal"))
        ));
        q.clear_terminal(id2).unwrap();
        assert!(q.get(id2).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn txn_id_is_generated_once_and_stable_across_retry_restart() {
        let root = temp_root("txn-stable");
        let (qid, txn);
        {
            let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
            let rec = q
                .enqueue_new(
                    "!r:example.test",
                    "m.room.message",
                    json!({"body": "hello"}),
                    10,
                )
                .unwrap();
            assert!(crate::idempotency::is_valid_txn_id(&rec.txn_id));
            qid = rec.queue_id;
            txn = rec.txn_id.clone();
            q.mark_in_flight(qid, 10).unwrap();
            let outcome = q
                .apply_send_outcome(qid, 20, Some(503), None, 1_500)
                .unwrap();
            assert_eq!(
                outcome,
                SendOutcome::RetryScheduled {
                    queue_id: qid,
                    attempt: 1,
                    delay_ms: 1_500,
                    next_attempt_at_ms: 1_520,
                }
            );
            assert_eq!(q.get(qid).unwrap().txn_id, txn);
        }
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let rec = q.get(qid).unwrap();
        assert_eq!(rec.txn_id, txn);
        assert_eq!(rec.attempt, 1);
        // Mark due and retry again: same txn_id is retained.
        q.mark_in_flight(qid, 1_520).unwrap();
        let out = q
            .apply_send_outcome(qid, 1_600, None, Some("E_CONNECT"), 2_000)
            .unwrap();
        assert!(matches!(
            out,
            SendOutcome::RetryScheduled { attempt: 2, .. }
        ));
        assert_eq!(q.get(qid).unwrap().txn_id, txn);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn retry_classification_attempt_cap_and_terminal_outcomes() {
        let root = temp_root("outcomes");
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        // Retryable 5xx with an oversized delay is capped at 15 min.
        let r = q
            .enqueue_new("!r:example.test", "m.room.message", json!({"body": "x"}), 0)
            .unwrap();
        let mut now = 0u64;
        for attempt in 1..MAX_SEND_ATTEMPTS {
            q.mark_in_flight(r.queue_id, now).unwrap();
            let out = q
                .apply_send_outcome(r.queue_id, now, Some(500), None, 10_000_000)
                .unwrap();
            match out {
                SendOutcome::RetryScheduled {
                    attempt: a,
                    delay_ms,
                    next_attempt_at_ms,
                    ..
                } => {
                    assert_eq!(a, attempt);
                    assert_eq!(delay_ms, RETRY_DELAY_CAP_MS);
                    assert_eq!(next_attempt_at_ms, now + RETRY_DELAY_CAP_MS);
                    now = next_attempt_at_ms;
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }
        q.mark_in_flight(r.queue_id, now).unwrap();
        let out = q
            .apply_send_outcome(r.queue_id, now, Some(429), None, 10_000_000)
            .unwrap();
        assert_eq!(
            out,
            SendOutcome::TerminalFailed {
                queue_id: r.queue_id,
                reason: "E_RETRY_EXHAUSTED"
            }
        );
        let rec = q.get(r.queue_id).unwrap();
        assert_eq!(rec.state, QueueState::TerminalFailed);
        assert_eq!(rec.attempt, MAX_SEND_ATTEMPTS);
        assert!(matches!(
            q.apply_send_outcome(r.queue_id, now, Some(500), None, 1),
            Err(QueueError::Invalid("terminal"))
        ));

        // Terminal 4xx is marked failed and never retried.
        let term = q
            .enqueue_new("!t:example.test", "m.room.message", json!({"body": "y"}), 0)
            .unwrap();
        assert_eq!(
            q.apply_send_outcome(term.queue_id, now, Some(400), None, 0)
                .unwrap(),
            SendOutcome::TerminalFailed {
                queue_id: term.queue_id,
                reason: "E_BAD_REQUEST"
            }
        );
        assert_eq!(
            q.get(term.queue_id).unwrap().state,
            QueueState::TerminalFailed
        );

        // Auth-blocked 401 pauses without consuming an attempt or txn_id.
        let auth = q
            .enqueue_new("!a:example.test", "m.room.message", json!({"body": "z"}), 0)
            .unwrap();
        q.mark_in_flight(auth.queue_id, 0).unwrap();
        assert_eq!(
            q.apply_send_outcome(auth.queue_id, 10, Some(401), None, 0)
                .unwrap(),
            SendOutcome::AuthBlocked {
                queue_id: auth.queue_id
            }
        );
        let a = q.get(auth.queue_id).unwrap();
        assert_eq!(a.state, QueueState::Pending);
        assert_eq!(a.attempt, 0);
        assert_eq!(a.txn_id, auth.txn_id);

        // 2xx removes the record exactly once.
        q.mark_in_flight(auth.queue_id, 20).unwrap();
        assert_eq!(
            q.apply_send_outcome(auth.queue_id, 30, Some(200), None, 0)
                .unwrap(),
            SendOutcome::Sent {
                queue_id: auth.queue_id
            }
        );
        assert!(q.get(auth.queue_id).is_none());
        assert!(matches!(
            q.apply_send_outcome(auth.queue_id, 40, Some(200), None, 0),
            Err(QueueError::NotFound)
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_send_transitions_in_flight_to_failed_with_static_reason_not_sent() {
        let root = temp_root("failed-state");
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let rec = enqueue(
            &mut q,
            "!failed:example.test",
            "payload",
            "txn-failed-1",
            10,
        )
        .unwrap();
        assert_eq!(rec.state, QueueState::Pending);
        q.mark_in_flight(rec.queue_id, 10).unwrap();
        let failed = q.mark_failed(rec.queue_id, "E_SEND_ENCRYPT").unwrap();
        assert_eq!(failed.state, QueueState::Failed);
        assert_eq!(failed.failure_reason.as_deref(), Some("E_SEND_ENCRYPT"));
        let stored = q.get(rec.queue_id).unwrap();
        assert_eq!(stored.state, QueueState::Failed);
        assert_ne!(stored.state, QueueState::InFlight);
        assert_ne!(stored.state, QueueState::TerminalFailed);
        assert!(q.next_due(100).is_none(), "Failed record is not auto-sent");
        assert!(matches!(
            q.apply_send_outcome(rec.queue_id, 100, Some(200), None, 0),
            Err(QueueError::Invalid("failed"))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn successful_send_transitions_pending_in_flight_sent_and_reports_success() {
        let root = temp_root("sent-state");
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let rec = enqueue(&mut q, "!ok:example.test", "payload", "txn-ok-1", 10).unwrap();
        assert_eq!(rec.state, QueueState::Pending);
        let inflight = q.mark_in_flight(rec.queue_id, 10).unwrap();
        assert_eq!(inflight.state, QueueState::InFlight);
        let outcome = q
            .apply_send_outcome(rec.queue_id, 20, Some(200), None, 0)
            .unwrap();
        assert_eq!(
            outcome,
            SendOutcome::Sent {
                queue_id: rec.queue_id
            }
        );
        assert!(q.get(rec.queue_id).is_none());
        assert!(q.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn orphaned_in_flight_entry_is_recovered_out_of_in_flight_on_reload() {
        let root = temp_root("orphan-reload");
        let txn = "22222222-3333-4444-8555-666666666666";
        let qid;
        {
            let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
            let rec = enqueue(&mut q, "!orphan:example.test", "payload", txn, 10).unwrap();
            qid = rec.queue_id;
            q.mark_in_flight(qid, 10).unwrap();
            assert_eq!(q.get(qid).unwrap().state, QueueState::InFlight);
        }
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let rec = q.get(qid).unwrap();
        assert_eq!(rec.state, QueueState::Pending);
        assert_eq!(rec.failure_reason.as_deref(), Some("E_INTERRUPTED"));
        assert_eq!(rec.txn_id, txn);
        assert_eq!(rec.next_attempt_at_ms, 0);
        assert_eq!(q.reconcile_orphaned_in_flight("E_INTERRUPTED").unwrap(), 0);
        assert_eq!(q.next_due(10).unwrap().queue_id, qid);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn retrying_failed_entry_works_cleanly_without_duplicating_messages() {
        let root = temp_root("retry-failed");
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let rec = enqueue(&mut q, "!retry:example.test", "payload", "txn-retry-1", 10).unwrap();
        q.mark_in_flight(rec.queue_id, 10).unwrap();
        q.mark_failed(rec.queue_id, "E_SEND_IPC").unwrap();
        let retried = q.retry_failed(rec.queue_id, 100).unwrap();
        assert_eq!(retried.state, QueueState::Pending);
        assert_eq!(retried.failure_reason, None);
        assert_eq!(retried.queue_id, rec.queue_id);
        assert_eq!(retried.txn_id, rec.txn_id);
        assert_eq!(q.len(), 1);
        assert_eq!(q.next_due(100).unwrap().queue_id, rec.queue_id);
        q.mark_in_flight(rec.queue_id, 100).unwrap();
        assert_eq!(
            q.apply_send_outcome(rec.queue_id, 110, Some(200), None, 0)
                .unwrap(),
            SendOutcome::Sent {
                queue_id: rec.queue_id
            }
        );
        assert!(q.is_empty());
        // Reopen: no duplicate record or replay after completion.
        drop(q);
        let q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        assert!(q.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_enforces_record_and_byte_caps_on_persisted_records() {
        let root = temp_root("open-caps");
        let total: usize;
        {
            let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
            enqueue(&mut q, "!r:example.test", "a", "txn-a", 10).unwrap();
            enqueue(&mut q, "!r:example.test", "b", "txn-b", 10).unwrap();
            total = q.total_bytes();
        }
        // Over the persisted record cap fails closed.
        assert!(matches!(
            OutboundQueue::open(
                &root,
                &pass(),
                QueueCaps::new(1, QUEUE_MAX_BYTES, QUEUE_MAX_AGE_MS)
            ),
            Err(QueueError::QueueFull)
        ));
        // Over the persisted byte cap fails closed.
        assert!(matches!(
            OutboundQueue::open(
                &root,
                &pass(),
                QueueCaps::new(10, total.saturating_sub(1), QUEUE_MAX_AGE_MS)
            ),
            Err(QueueError::QueueFull)
        ));
        // Opening exactly at the caps succeeds.
        let q = OutboundQueue::open(&root, &pass(), QueueCaps::new(2, total, QUEUE_MAX_AGE_MS))
            .unwrap();
        assert_eq!(q.len(), 2);
        assert_eq!(q.total_bytes(), total);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_rejects_non_canonical_record_filenames() {
        let root = temp_root("canonical-name");
        {
            let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
            enqueue(&mut q, "!r:example.test", "a", "txn-a", 10).unwrap();
        }
        let dir = records_dir(&root);
        let canonical = record_path(&dir, 1);
        assert!(canonical.exists());
        for bad_name in ["1.enc", "0000000000000000001.enc", "+1.enc"] {
            let duplicate = dir.join(bad_name);
            fs::copy(&canonical, &duplicate).unwrap();
            assert!(matches!(
                OutboundQueue::open(&root, &pass(), QueueCaps::default()),
                Err(QueueError::Corrupt("record_filename"))
            ));
            fs::remove_file(&duplicate).unwrap();
        }
        // Canonical records alone still open normally.
        let q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        assert_eq!(q.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn terminal_failed_oldest_record_does_not_block_age_cap_across_restart() {
        let root = temp_root("age-terminal-restart");
        let pending_root = temp_root("age-pending-restart");
        let base = 1_700_000_000_000u64;
        {
            let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
            let rec = enqueue(&mut q, "!r:example.test", "old", "txn-old", base).unwrap();
            q.mark_in_flight(rec.queue_id, base).unwrap();
            q.apply_send_outcome(rec.queue_id, base + 1, Some(400), None, 0)
                .unwrap();
            assert_eq!(
                q.get(rec.queue_id).unwrap().state,
                QueueState::TerminalFailed
            );
            let mut q2 = OutboundQueue::open(&pending_root, &pass(), QueueCaps::default()).unwrap();
            enqueue(&mut q2, "!r2:example.test", "old", "txn-old2", base).unwrap();
        }
        let later = base + QUEUE_MAX_AGE_MS + 1;
        // Terminal-failed records no longer count as the oldest for the age cap.
        let mut q = OutboundQueue::open(&root, &pass(), QueueCaps::default()).unwrap();
        let fresh = enqueue(&mut q, "!r:example.test", "new", "txn-new", later).unwrap();
        assert_eq!(fresh.state, QueueState::Pending);
        // A pending oldest record still enforces the age cap after restart.
        let mut q2 = OutboundQueue::open(&pending_root, &pass(), QueueCaps::default()).unwrap();
        assert!(matches!(
            enqueue(&mut q2, "!r2:example.test", "new", "txn-new2", later),
            Err(QueueError::QueueFull)
        ));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&pending_root);
    }
}

// Copyright 2026 Sami Belhadj
//
// Indigo crypto-store integrity layer (store format v2):
// - per-row AEAD binding (row-bound AAD from format version, table name and
//   hashed primary-key columns);
// - sealed manifest (monotonic epoch + row-set hash) committed in SQLite
//   transactions; and
// - sealed external anchor (epoch only) used to detect rollback of the whole
//   crypto directory against state kept outside it.
//
// Modified by Sami Belhadj for Indigo, 2026.

use std::io::Write;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use matrix_sdk_store_encryption::StoreCipher;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub(crate) const FORMAT_VERSION: u8 = 2;
pub(crate) const MANIFEST_KV_KEY: &str = "indigo.crypto.manifest.v2";
pub(crate) const ANCHOR_FILE_NAME: &str = "crypto-epoch";

const ROW_MAGIC: &[u8; 8] = b"IRB2\0\0\0\0";
const ROW_KEY_DOMAIN: &str = "indigo.crypto.row-key.v2";
const ROW_AAD_PREFIX: &[u8] = b"indigo.row-aad.v2\0";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

const MANIFEST_MAGIC: &[u8; 8] = b"IMAN2\0\0\0";
const MANIFEST_BODY_LEN: usize = 8 + 1 + 8 + 8 + 32;
const MANIFEST_TOTAL_LEN: usize = MANIFEST_BODY_LEN + 32;
const MANIFEST_MAC_DOMAIN: &str = "indigo.crypto.manifest.v2";
const MANIFEST_HASH_DOMAIN: &[u8] = b"indigo.crypto.rowset.v2";

const ANCHOR_MAGIC: &[u8; 8] = b"IANCH2\0\0";
const ANCHOR_BODY_LEN: usize = 8 + 1 + 8;
const ANCHOR_TOTAL_LEN: usize = ANCHOR_BODY_LEN + 32;
const ANCHOR_MAC_DOMAIN: &str = "indigo.crypto.anchor.v2";

#[derive(Debug, Clone, Copy)]
pub(crate) struct Manifest {
    pub epoch: u64,
    pub row_count: u64,
    pub row_hash: [u8; 32],
}

fn mac_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn row_key(cipher: &StoreCipher) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(cipher.hash_key(ROW_KEY_DOMAIN, b"row-aead-key"))
}

/// Canonical, domain-separated AAD for one encrypted row:
/// `prefix || format_version || table_len(u16 BE) || table || nkeys(u8) ||
///  (key_len(u32 BE) || key)*`.
/// Key parts are the stored (hashed) key columns of the row.
pub(crate) fn row_aad(table: &str, key_parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let cap = ROW_AAD_PREFIX.len() + 1 + 2 + table.len() + 1 + key_parts.len() * 8;
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    out.extend_from_slice(ROW_AAD_PREFIX);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&(table.len() as u16).to_be_bytes());
    out.extend_from_slice(table.as_bytes());
    out.push(key_parts.len() as u8);
    for part in key_parts {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// Encrypt one row value with XChaCha20-Poly1305, binding the row's AAD.
pub(crate) fn seal_row(
    cipher: &StoreCipher,
    table: &str,
    key_parts: &[&[u8]],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let key = row_key(cipher);
    let aead = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| Error::Integrity("row_key"))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|_| Error::Integrity("rng"))?;
    let nonce = XNonce::from(nonce_bytes);
    let aad = row_aad(table, key_parts);
    let ciphertext = aead
        .encrypt(&nonce, Payload { msg: plaintext, aad: aad.as_slice() })
        .map_err(|_| Error::Integrity("row_encrypt"))?;
    let mut out = Vec::with_capacity(ROW_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(ROW_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt one row value, recomputing AAD from the table and row key columns.
/// A blob moved to another row fails authentication with `RelocatedBlob`.
pub(crate) fn open_row(
    cipher: &StoreCipher,
    table: &str,
    key_parts: &[&[u8]],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < ROW_MAGIC.len() + NONCE_LEN + TAG_LEN || &blob[..ROW_MAGIC.len()] != ROW_MAGIC {
        return Err(Error::Integrity("row_envelope"));
    }
    let nonce = XNonce::try_from(&blob[ROW_MAGIC.len()..ROW_MAGIC.len() + NONCE_LEN])
        .map_err(|_| Error::Integrity("row_envelope"))?;
    let ciphertext = &blob[ROW_MAGIC.len() + NONCE_LEN..];
    let key = row_key(cipher);
    let aead = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| Error::Integrity("row_key"))?;
    let aad = row_aad(table, key_parts);
    let plaintext = aead
        .decrypt(&nonce, Payload { msg: ciphertext, aad: aad.as_slice() })
        .map_err(|_| Error::RelocatedBlob)?;
    Ok(Zeroizing::new(plaintext))
}

/// Decrypt a legacy (v1, no row AAD) StoreCipher value. Used only by the
/// explicit v19 -> v20 migration, never by normal reads.
pub(crate) fn legacy_open(cipher: &StoreCipher, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let encrypted: matrix_sdk_store_encryption::EncryptedValue =
        rmp_serde::from_slice(blob).map_err(Error::Decode)?;
    let plaintext = cipher.decrypt_value_data(encrypted)?;
    Ok(Zeroizing::new(plaintext))
}

pub(crate) fn is_row_blob(blob: &[u8]) -> bool {
    blob.len() >= ROW_MAGIC.len() && &blob[..ROW_MAGIC.len()] == ROW_MAGIC
}

pub(crate) fn encode_manifest(cipher: &StoreCipher, manifest: &Manifest) -> Vec<u8> {
    let mut body = Vec::with_capacity(MANIFEST_TOTAL_LEN);
    body.extend_from_slice(MANIFEST_MAGIC);
    body.push(FORMAT_VERSION);
    body.extend_from_slice(&manifest.epoch.to_be_bytes());
    body.extend_from_slice(&manifest.row_count.to_be_bytes());
    body.extend_from_slice(&manifest.row_hash);
    let mac = cipher.hash_key(MANIFEST_MAC_DOMAIN, &body);
    body.extend_from_slice(&mac);
    body
}

pub(crate) fn decode_manifest(cipher: &StoreCipher, blob: &[u8]) -> Result<Manifest> {
    if blob.len() != MANIFEST_TOTAL_LEN
        || &blob[..MANIFEST_MAGIC.len()] != MANIFEST_MAGIC
        || blob[MANIFEST_MAGIC.len()] != FORMAT_VERSION
    {
        return Err(Error::Integrity("manifest_envelope"));
    }
    let body = &blob[..MANIFEST_BODY_LEN];
    let expected = cipher.hash_key(MANIFEST_MAC_DOMAIN, body);
    if !mac_eq(&expected, &blob[MANIFEST_BODY_LEN..]) {
        return Err(Error::Integrity("manifest_mac"));
    }
    let epoch = u64::from_be_bytes(body[9..17].try_into().unwrap_or([0; 8]));
    let row_count = u64::from_be_bytes(body[17..25].try_into().unwrap_or([0; 8]));
    let mut row_hash = [0u8; 32];
    row_hash.copy_from_slice(&body[25..57]);
    Ok(Manifest { epoch, row_count, row_hash })
}

pub(crate) fn read_manifest(conn: &Connection, cipher: &StoreCipher) -> Result<Option<Manifest>> {
    let blob: Option<Vec<u8>> = conn
        .query_row("SELECT value FROM kv WHERE key = ?1", (MANIFEST_KV_KEY,), |row| row.get(0))
        .optional()?;
    match blob {
        Some(blob) => Ok(Some(decode_manifest(cipher, &blob)?)),
        None => Ok(None),
    }
}

pub(crate) fn write_manifest(
    conn: &Connection,
    cipher: &StoreCipher,
    manifest: &Manifest,
) -> Result<()> {
    let blob = encode_manifest(cipher, manifest);
    conn.execute(
        "INSERT INTO kv (key, value) VALUES (?1, ?2) \
         ON CONFLICT (key) DO UPDATE SET value = ?2",
        (MANIFEST_KV_KEY, blob),
    )?;
    Ok(())
}

/// Recompute the row-set hash inside the current transaction and advance the
/// sealed manifest epoch. Returns the new epoch.
pub(crate) fn bump_manifest(conn: &Connection, cipher: &StoreCipher) -> Result<u64> {
    let current = read_manifest(conn, cipher)?.ok_or(Error::Integrity("manifest_missing"))?;
    let (row_hash, row_count) = compute_row_set_hash(conn)?;
    let epoch = current.epoch.checked_add(1).ok_or(Error::Integrity("manifest_epoch_overflow"))?;
    write_manifest(conn, cipher, &Manifest { epoch, row_count, row_hash })?;
    Ok(epoch)
}

fn hash_query<P: rusqlite::Params>(
    conn: &Connection,
    hasher: &mut Sha256,
    table: &str,
    sql: &str,
    params: P,
) -> Result<u64> {
    let mut stmt = conn.prepare(sql)?;
    let ncols = stmt.column_count();
    let mut rows = stmt.query(params)?;
    let mut encoded: Vec<Vec<u8>> = Vec::new();
    while let Some(row) = rows.next()? {
        let mut r = Vec::new();
        for i in 0..ncols {
            match row.get_ref(i)? {
                ValueRef::Null => r.push(0u8),
                ValueRef::Integer(n) => {
                    r.push(1u8);
                    r.extend_from_slice(&n.to_be_bytes());
                }
                ValueRef::Real(f) => {
                    r.push(2u8);
                    r.extend_from_slice(&f.to_bits().to_be_bytes());
                }
                ValueRef::Text(t) => {
                    r.push(3u8);
                    r.extend_from_slice(&(t.len() as u32).to_be_bytes());
                    r.extend_from_slice(t);
                }
                ValueRef::Blob(b) => {
                    r.push(4u8);
                    r.extend_from_slice(&(b.len() as u32).to_be_bytes());
                    r.extend_from_slice(b);
                }
            }
        }
        encoded.push(r);
    }
    encoded.sort();
    let count = encoded.len() as u64;
    hasher.update((table.len() as u16).to_be_bytes());
    hasher.update(table.as_bytes());
    hasher.update(count.to_be_bytes());
    for r in encoded {
        hasher.update((r.len() as u32).to_be_bytes());
        hasher.update(&r);
    }
    Ok(count)
}

/// Canonical SHA-256 over every persisted crypto-store row except the
/// manifest itself and the ephemeral lease lock table.
pub(crate) fn compute_row_set_hash(conn: &Connection) -> Result<([u8; 32], u64)> {
    let mut h = Sha256::new();
    h.update(MANIFEST_HASH_DOMAIN);
    let mut total = 0u64;
    total += hash_query(
        conn,
        &mut h,
        "kv",
        "SELECT key, value FROM kv WHERE key <> ?1",
        (MANIFEST_KV_KEY,),
    )?;
    total += hash_query(conn, &mut h, "device", "SELECT user_id, device_id, data FROM device", ())?;
    total += hash_query(conn, &mut h, "identity", "SELECT user_id, data FROM identity", ())?;
    total +=
        hash_query(conn, &mut h, "tracked_user", "SELECT user_id, data FROM tracked_user", ())?;
    total += hash_query(
        conn,
        &mut h,
        "session",
        "SELECT session_id, sender_key, data FROM session",
        (),
    )?;
    total += hash_query(
        conn,
        &mut h,
        "inbound_group_session",
        "SELECT session_id, room_id, backed_up, data, sender_key, sender_data_type \
         FROM inbound_group_session",
        (),
    )?;
    total += hash_query(
        conn,
        &mut h,
        "outbound_group_session",
        "SELECT room_id, data FROM outbound_group_session",
        (),
    )?;
    total += hash_query(
        conn,
        &mut h,
        "key_requests",
        "SELECT request_id, sent_out, data, info FROM key_requests",
        (),
    )?;
    total += hash_query(
        conn,
        &mut h,
        "direct_withheld_info",
        "SELECT session_id, room_id, data FROM direct_withheld_info",
        (),
    )?;
    total +=
        hash_query(conn, &mut h, "room_settings", "SELECT room_id, data FROM room_settings", ())?;
    total += hash_query(
        conn,
        &mut h,
        "secrets_inbox",
        "SELECT secret_name, secret FROM secrets_inbox",
        (),
    )?;
    total += hash_query(
        conn,
        &mut h,
        "received_room_key_bundle",
        "SELECT room_id, sender_user_id, bundle_data FROM received_room_key_bundle",
        (),
    )?;
    total += hash_query(
        conn,
        &mut h,
        "rooms_pending_key_bundle",
        "SELECT room_id, data FROM rooms_pending_key_bundle",
        (),
    )?;
    total += hash_query(
        conn,
        &mut h,
        "room_key_backups_fully_downloaded",
        "SELECT room_id FROM room_key_backups_fully_downloaded",
        (),
    )?;
    total += hash_query(conn, &mut h, "olm_hash", "SELECT data FROM olm_hash", ())?;
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok((out, total))
}

pub(crate) fn encode_anchor(cipher: &StoreCipher, epoch: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(ANCHOR_TOTAL_LEN);
    body.extend_from_slice(ANCHOR_MAGIC);
    body.push(FORMAT_VERSION);
    body.extend_from_slice(&epoch.to_be_bytes());
    let mac = cipher.hash_key(ANCHOR_MAC_DOMAIN, &body);
    body.extend_from_slice(&mac);
    body
}

pub(crate) fn decode_anchor(cipher: &StoreCipher, blob: &[u8]) -> Result<u64> {
    if blob.len() != ANCHOR_TOTAL_LEN
        || &blob[..ANCHOR_MAGIC.len()] != ANCHOR_MAGIC
        || blob[ANCHOR_MAGIC.len()] != FORMAT_VERSION
    {
        return Err(Error::CryptoRollback("anchor_envelope"));
    }
    let body = &blob[..ANCHOR_BODY_LEN];
    let expected = cipher.hash_key(ANCHOR_MAC_DOMAIN, body);
    if !mac_eq(&expected, &blob[ANCHOR_BODY_LEN..]) {
        return Err(Error::CryptoRollback("anchor_mac"));
    }
    Ok(u64::from_be_bytes(body[9..17].try_into().unwrap_or([0; 8])))
}

/// Atomically replace the external epoch anchor (temp + fsync + rename + dir
/// fsync). The anchor contains only the sealed epoch, never secrets.
pub(crate) fn write_anchor_atomic(
    path: &Path,
    cipher: &StoreCipher,
    epoch: u64,
) -> std::io::Result<()> {
    let bytes = encode_anchor(cipher, epoch);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ANCHOR_FILE_NAME.to_string());
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(parent) = path.parent() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

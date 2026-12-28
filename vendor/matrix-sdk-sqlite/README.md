Indigo vendored patches (matrix-sdk-sqlite 0.21.0, Apache-2.0):

1. `src/crypto_store.rs` `initialize_store` creates new databases with
   `PRAGMA journal_mode = DELETE` instead of `wal`, because VioletOS `/data`
   ordinary-file `MAP_SHARED` mappings are private/not written back, which
   breaks SQLite WAL `-shm` across connections (`disk I/O error`).
   `synchronous=FULL`, cache and journal size settings still come from
   `SqliteStoreConfig`.

2. Crypto-store integrity, store format v2 (SQLite schema version 20):
   - `src/integrity.rs` implements per-row AEAD encryption
     (XChaCha20-Poly1305 with a key derived from the store cipher) binding
     each encrypted value to its row with domain-separated AAD over
     `(format version, table name, hashed primary-key columns)`. A blob moved
     to another row fails authentication and returns the typed
     `Error::RelocatedBlob`; decoded identity fields (user/device, session,
     room, request id, ...) are also verified against the row key.
   - Every committed crypto-store write transaction also updates a sealed
     manifest row in `kv` (monotonic epoch, row count, canonical SHA-256 over
     the persisted row set except ephemeral lease locks, MAC'd under the
     store cipher) and then atomically replaces the optional external anchor
     configured with `SqliteStoreConfig::integrity_anchor` (epoch only,
     sealed). On open the manifest MAC, row-set hash, and anchor epoch are
     verified; an older manifest or tampered/missing anchor fails closed with
     typed `OpenStoreError::Rollback` / `OpenStoreError::Integrity`.
   - Existing valid format-v19 databases are migrated in place on open:
     every legacy `StoreCipher` row value is decrypted and re-encrypted with
     its row-bound envelope, then the epoch-0 manifest is written in the same
     immediate transaction (a failure rolls the whole upgrade back and the
     database stays at version 19). New/first-run stores write the same
     epoch-0 baseline.
   - `SqliteStoreConfig` gains `integrity_anchor(path)` and
     `SqliteCryptoStore` gains `integrity_epoch()`. No behaviour changes for
     valid current-format stores beyond the upgraded on-disk envelope.

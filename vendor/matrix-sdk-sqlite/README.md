

---
Indigo Stage 2 CP2 vendored patch (matrix-sdk-sqlite 0.21.0, Apache-2.0):
`src/crypto_store.rs` `initialize_store` creates new databases with
`PRAGMA journal_mode = DELETE` instead of `wal`, because VioletOS `/data`
ordinary-file `MAP_SHARED` mappings are private/not written back, which
breaks SQLite WAL `-shm` across connections (`disk I/O error`). No other
behaviour is changed; `synchronous=FULL`, cache and journal size settings
still come from `SqliteStoreConfig`.

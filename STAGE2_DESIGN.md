# Stage 2 design — Indigo crypto-core / net-worker split (QEMU only)

Status: **Checkpoint 0 design, revised through Checkpoint 4** (CP1–CP4
implementation status/evidence in sections 10–12; Stage 2 is complete and
landed on `main` at `8088c7fa736e2cffb98214be139acda637cef84f`, pushed).
Branch (historical origin): `stage2-core` at `$HOME/indigo-agent-d`, cut
from `main` (pre-rewrite commit, no longer available) with `stage1-fixes` (pre-rewrite commit, no longer available) and `test-infra`
(pre-rewrite commit, no longer available) merged into the branch. Current repository state: `main` at
`8088c7fa736e2cffb98214be139acda637cef84f` (pushed); `stage2-cp4` kept locally at a pre-rewrite commit, no longer available, as the pre-merge
rollback reference; `stage2-cp3` (pre-rewrite commit, no longer available) deleted from the remote.
VioletOS baseline: `262b9f2ac2a462dc34b758f72cc566b5e422dd0c` in the fresh
worktree `$HOME/violetos-agent-d` (no uncommitted patches; packaging
applies only the documented test-only Home visibility patch).

Scope is Stage 2 only: OlmMachine in memory first, encrypted store, login and
session restore through indigo-net against the local throwaway test homeserver,
minimal sync with minimal state, SAS/emoji verification, cross-signing status
and unverified-sender warnings, guest-log secrecy test, and THREAT_MODEL
mapping. **No Stage 3, no UI work.** (The original checkpoint rule "no merges,
no pushes" applied while checkpoints were in development; Stage 2 has since
been landed and pushed — see §12.) The Fogona handset gate stays **OPEN**;
nothing in Stage 2 is a handset verification. QEMU is AArch64 only. Any item
not exercised is marked **UNVERIFIED**.

## 1. Toolchain and dependency decision (pinned)

| Item | Decision |
| --- | --- |
| Rust toolchain | **Rust 1.98.1** (`rustc 1.98.1 (48a229cea 2026-09-01)`), `cargo 1.98.1`, target `aarch64-unknown-linux-musl`; `rust-toolchain.toml` pins `channel = "1.98.1"` and the musl target; workspace `rust-version = "1.96"` (MSRV of matrix-sdk 0.21) |
| Crypto | `matrix-sdk-crypto = "=0.21.0"`, `default-features = false`, no `qrcode`/`js`/`testing` |
| Store | `matrix-sdk-sqlite = "=0.21.0"`, `default-features = false`, `features = ["crypto-store", "bundled"]` (official `SqliteCryptoStore`, bundled SQLite via rusqlite/libsqlite3-sys, `StoreCipher` encryption; CP2 uses a minimal path-vendored copy at `vendor/matrix-sdk-sqlite` whose only change is `PRAGMA journal_mode = DELETE` for new DBs because SQLite WAL `-shm` fails on VioletOS `/data` — see §4.2) |
| Store encryption | `matrix-sdk-store-encryption = "=0.21.0"` (`StoreCipher`) |
| Ruma types | `ruma = "=0.18.0"` (the exact line matrix-sdk-crypto 0.21 resolves), `client-api-c` |
| Async runtime | `tokio` with `rt` + `time` + `sync` (current-thread runtime; no `net`, no `signals`, no `timerfd`) |
| Zeroize | `zeroize` in both indigo-core and indigo-net for tokens/passwords/HTTP secret buffers |
| Lockfile | `Cargo.lock` regenerated with the toolchain above, committed in Checkpoint 1, builds run with `--locked` |

Why not Rust 1.91.1 + matrix-sdk 0.16.1 (Agent B's conditional
recommendation): under 1.91.1 every matrix-sdk release had 11–14 active RustSec
advisories (matrix-sdk 0.16.1, matrix-sdk-crypto 0.16.1, vodozemac 0.9.0,
ruma-identifiers-validation 0.12.1) plus `libsqlite3-sys` 0.35.0
CVE-2026-119375, all fixed only in matrix-sdk ≥ 0.20.1 (Rust ≥ 1.96). Rust 1.98.1
was already available locally. A scratch lockfile with the exact dependency set
above (`matrix-sdk-crypto`/`matrix-sdk-sqlite`/`matrix-sdk-store-encryption`
0.21.0, `ruma` 0.18.0, `libsqlite3-sys` 0.40.0, `rusqlite` 0.43.0, `vodozemac`
0.12.0, `ruma-identifiers-validation` 0.14.1, `curve25519-dalek` 5.1.0,
`imbl-sized-chunks` 0.2.0) resolved 258 packages and `cargo audit --file
Cargo.lock` reported **0 vulnerabilities**. The real `Cargo.lock`, `cargo tree`,
`cargo audit` and binary results are re-run and reported at Checkpoint 1.

Toolchain changes in this checkpoint: `rust-toolchain.toml` (`1.98.1`),
workspace `rust-version` (`1.96`), and the test-infra ARM64 CI workflow's
`RUST_TOOLCHAIN` (`1.98.1`) so CI matches the pin. Stage 1 code is re-tested
under 1.98.1 at Checkpoint 1.

Note on C compilation (`bundled` SQLite): the NDK clang needs musl headers for
SQLite's C sources. The Stage 2 build script points
`CFLAGS_aarch64_unknown_linux_musl` at a read-only copy of the VioletOS musl
1.2.5 sysroot (`include/` + `lib/libc.a`) kept under ignored `build/`, in
addition to Stage 1's exact rust-lld static-PIE flags (`relro_seal`,
`no-unwind.ld`, `rcrt1.o`, `-pie --no-dynamic-linker -static`).

## 2. Architecture and boundary mapping

| THREAT_MODEL name | Crate / app | Runs where | Capabilities (manifest) | Holds |
| --- | --- | --- | --- | --- |
| **crypto-core** | `indigo-core` | `/apps/indigo-core` | `ipc: connect indigo-net` only; **no `Cap::Net`**, no `serve:` | OlmMachine identity/one-time/Megolm keys, cross-signing keys, device/verification state, encrypted crypto store + session record, canonical access token, decrypted plaintext (transient), trust verdicts/warnings |
| **net-worker** | `indigo-net` | `/apps/indigo-net` | `caps: net`, `ipc: accept indigo-core` | TLS 1.3/HTTP transport, egress guard, Sliding Sync session state (pos, subscription), opaque HTTP/Sliding-Sync request/response bytes; login password and bearer token **transiently in memory**; never E2EE private keys or decrypted plaintext |
| **ui-shell** | `indigo-ui` | not built in Stage 2 | none | Nothing in Stage 2 (crate shell only; no UI code) |

The boot-image manifests are unchanged from Stage 1 (`stage1-apps/indigo-core/
manifest.txt`: `ipc: connect indigo-net`; `stage1-apps/indigo-net/manifest.txt`:
`caps: net`, `ipc: accept indigo-core`). No new capability, no new IPC service
name, no `serve:` grant. The channel stays `/dev/violet/ipc/connect/indigo-net`
<-> `/dev/violet/ipc/listen/indigo-net` with the runtime-injected identity line
`violet-ipc 1 indigo-core\n`, checked against the exact peer allow-list
(`indigo-core` only) as in Stage 1.

### Can matrix-sdk be split this way? Yes — using matrix-sdk-crypto (sans-io)

**Feasibility confirmed against the 0.21.0 sources** (not the full `matrix-sdk`
client). `matrix-sdk-crypto::OlmMachine` is explicitly a sans-network state
machine:

- `OlmMachineBuilder::new(user, device).with_crypto_store(store).build()`
  (memory store by default; `SqliteCryptoStore` for the persistent path).
- `outgoing_requests()` returns ruma request objects (`KeysUpload`,
  `KeysQuery`, `KeysClaim`, `ToDeviceRequest`, `SignatureUpload`,
  `RoomMessage`) plus verification requests. Core converts each to
  `(method, path, JSON body)` with ruma's `OutgoingRequest::
  try_into_http_request` using `SendAccessToken::None`, extracts only the path
  (never an absolute URL), attaches the bearer token as a separate IPC grant,
  and sends a bounded `HttpRequest` to indigo-net. Responses are parsed in core
  into the ruma `Response` type and handed back with
  `mark_request_as_sent(request_id, response)`.
- `receive_sync_changes_msc4186(EncryptionSyncChanges, &DecryptionSettings)` is
  the simplified Sliding Sync (MSC4186) entry point: core constructs
  `EncryptionSyncChanges` from the opaque sync JSON (to-device events, changed
  devices, one-time-key counts, unused fallback key types, next-batch token).
- `decrypt_room_event(&Raw<EncryptedEvent>, room_id, &settings)` returns the
  decrypted event and encryption info only inside core;
  `encrypt_room_event` produces ciphertext.
- Verification and trust: `request_verification` / `accept_verification_request`
  (verification requests), `VerificationRequest::start_sas`/`accept`,
  `Sas::accept`/`confirm`/`emoji`/`emoji_index`/`state`/
  `cancel`, `receive_verification_event`, `get_verification_request(s)`,
  `get_verification`, `cross_signing_status`, `bootstrap_cross_signing`,
  `get_device`/`get_user_devices`/`get_identity` with `Device::is_verified`,
  `is_cross_signed_by_owner`, `LocalTrust`, `UserIdentity::is_verified`.

What we deliberately do **not** use: the full `matrix-sdk` `Client`, its
`StateStore`/event cache/sliding-sync driver, its HTTP client/reqwest stack, or
the full SDK runtime. Core has no HTTP/TLS/socket dependency at all. Core does
not keep a full room-state model: Stage 2 keeps only bounded per-batch state
and the crypto store.

**Alternative if this split turned out not to work:** put the full
`matrix-sdk` `Client` in indigo-core with a custom HTTP transport that
serialises every request through the same IPC channel to indigo-net, and let
indigo-net stay a dumb TLS proxy. That would move Sliding Sync state and event
parsing into core, contrary to the Stage 2 split requirement, and pull in
reqwest/state-store dependencies; it is not needed because the sans-io split
above is supported by the crate.

### What indigo-net can and cannot see (explicit residual boundary)

E2EE private keys (identity, one-time, Olm/Megolm sessions, cross-signing) and
**decrypted plaintext** never leave indigo-core: decryption and encryption
happen only inside `OlmMachine` in core; indigo-net only handles Matrix HTTP
JSON requests/responses for endpoints where room content is E2EE ciphertext
(envelopes) or device/verification protocol messages, and it never parses or
stores room event content.

Two unavoidable transport exposures must be stated plainly:

1. **Login credentials / bearer token.** indigo-net terminates TLS to the
   homeserver, so it necessarily puts the login password into the `POST
   /_matrix/client/v3/login` request body and the access token into the
   `Authorization: Bearer …` header. Net holds them only in zeroizing buffers,
   never persists them (net has no store), never logs them, and wipes them on
   completion/SyncStop/exit. The **canonical** access token lives in
   indigo-core (memory + encrypted `/data/indigo-core/session.enc`); net keeps
   an in-memory copy only for the active Sliding Sync session and per-request
   grants.
2. **Matrix metadata and ciphertext envelopes.** Net sees homeserver hostname,
   paths, status codes, byte counts, room IDs in Sliding Sync requests, sync
   tokens (`pos`) and ciphertext payloads. That is by design and recorded in
   THREAT_MODEL; plaintext/message bodies never reach net.

The Login password is never persisted anywhere; the encrypted store is unlocked
with a separate **unlock passphrase** that only indigo-core receives (never
sent to net).

### Accepted limits (explicitly recorded)

`indigo-net` holds the bearer access token transiently as the TLS terminator:
it is placed in the `Authorization` header for each proxied request and kept
in memory for the duration of an active sync session, in zeroizing buffers,
never persisted and never logged, and is wiped on completion, `SYNC_STOP`
and exit. The login password is likewise transient in net while it is part of
the login HTTP request body and is never stored or logged. E2EE private keys
(identity, one-time, Olm/Megolm, cross-signing) and decrypted plaintext never
leave `indigo-core`; net only sees Matrix metadata and ciphertext envelopes.
The canonical access token lives in `indigo-core` (memory; encrypted session
record at Checkpoint 2/3). These are accepted residual transport exposures
and are mapped in `THREAT_MODEL.md`; they do not clear the open Fogona handset
gate.

## 3. Core-to-net IPC protocol v2

The Stage 1 v1 framing (`KIND_HTTP_GET`, `/_matrix/client/versions`) and its
host tests stay in the tree for the Stage 1 proof; Stage 2 adds a versioned v2
message layer in `indigo-core/src/protocol.rs` and `indigo-net/src/protocol.rs`
(implemented and unit-tested twice, byte-for-byte compatible). The Stage 1 QEMU
proof remains reproducible with the feature `indigo-net/stage1-proof` (build
script and runner kept); the Stage 2 QEMU image uses the v2 layer.

### 3.1 Frame layout and caps

Every frame is a 4-byte big-endian payload length followed by a 16-byte header
and body:

```
version u8 = 2 | msg_type u8 | flags u8 (bit0 = FIN) | reserved u8 = 0
request_id u32 BE | seq u16 BE | reserved2 u16 = 0 | total_len u32 BE
body[<= MAX_CHUNK_DATA]
```

| Constant | Value | Rationale |
| --- | ---: | --- |
| `MAX_FRAME_PAYLOAD` | 16,384 B | below VioletOS IPC loopback CAP (32,768 B per direction), so one frame fits in the bounded kernel queue |
| header | 16 B | fixed, validated before allocation |
| `MAX_CHUNK_DATA` | 16,368 B | `MAX_FRAME_PAYLOAD - 16` |
| `MAX_HTTP_REQUEST_BODY` | 65,536 B (64 KiB) | key uploads, login, sendToDevice, room send |
| `MAX_HTTP_RESPONSE_BODY` | 262,144 B (256 KiB) | bounded proxy/JSON response |
| `MAX_SYNC_BATCH_BODY` | 262,144 B (256 KiB) | one opaque Sliding Sync response |
| `MAX_INFLIGHT_REQUESTS` | 8 | core-side outstanding requests |
| `MAX_QUEUED_SYNC_BATCHES` | 2 | in-flight/ready batches in net's sync queue (max 512 KiB total) |
| `MAX_IPC_RX_QUEUE_BYTES` | 1,048,576 B (1 MiB) | core reassembly/queue bound; blocks IPC reader at cap (backpressure) |
| `MAX_PATH` | 256 B | endpoint path |
| `MAX_TOKEN` | 1,024 B | bearer grant bytes |
| `MAX_NEXT_POS` | 1,024 B | opaque Sliding Sync `pos` |
| `MAX_ROOM_ID` / `MAX_ROOM_IDS` | 255 B / 8 | minimal Sliding Sync subscriptions |
| `MAX_LIST_RANGES` / `MAX_RANGE_SPAN` | 4 / 8 | minimal Sliding Sync lists |
| `MAX_TIMELINE_LIMIT` / `MAX_TO_DEVICE_LIMIT` | 8 / 16 | per-room timeline and to-device caps |
| `MAX_SYNC_TIMEOUT_MS` | 5,000 ms | bounded long-poll (QEMU tests use ≤ 1,000 ms) |
| `MAX_IDENTITY_LINE` | 128 B | unchanged runtime identity line |

Rules: receiver rejects `version != 2`, unknown `msg_type`, non-zero reserved
bytes, `total_len > cap(msg_type)` **before allocating**, out-of-order `seq`,
`FIN` before `total_len` bytes or extra bytes, mismatched `request_id` inside a
multi-chunk message, or a chunked message from a different id while another is
being reassembled. Every decoded field uses bounded lengths and strict syntax
checks. Maximum protocol message sizes are enforced again after reassembly.
Frames are written under a single writer lock so chunks of one message never
interleave with another message.

### 3.2 Message types

Core → net:

| Type | Payload (bounded) | Purpose |
| --- | --- | --- |
| `HTTP_REQUEST (0x10)` | `method u8` (1 GET, 2 POST, 3 PUT), `auth_len u16`, `path_len u16`, `path[≤256]`, `auth[≤1024]` (may be empty), `body[≤64 KiB]` | One allow-listed Matrix client API request. `auth` is a bearer grant (secret, zeroized). Host is **not** in the message: net uses its compile-time pinned homeserver host (or test-only host under the test feature) |
| `SYNC_START (0x11)` | config: `room_subscriptions[≤8]` (`room_id[≤255]`, `timeline_limit`), `list_ranges[≤4]` (`start u16`, `end u16`, span ≤ 8), `to_device_limit`, `timeline_limit`, `timeout_ms[≤5000]`; `auth[≤1024]` | Starts the bounded Sliding Sync session in net (resets `pos` to none, installs subscription, stores the sync-session bearer grant in a zeroizing buffer) |
| `SYNC_ACK (0x12)` | `batch_id u64`, `next_pos_len u16`, `next_pos[≤1024]` | Core has parsed and processed batch `batch_id`; net stores `next_pos` as its only sync cursor and may poll again |
| `SYNC_STOP (0x13)` | empty | Stops the sync loop, wipes the sync-session bearer grant and subscription/pos |
| `PING (0x14)` | empty | Liveness / protocol check |
| `CANCEL (0x15)` | `target_id u32` | Cancel a queued/in-flight control request (bounded) |

Net → core:

| Type | Payload (bounded) | Purpose |
| --- | --- | --- |
| `HTTP_RESPONSE (0x20)` | `status u16`, `body[≤256 KiB]` | Response to `HTTP_REQUEST` with the same `request_id`; body opaque (JSON, ciphertext, login response) |
| `SYNC_STARTED (0x21)` | empty | Response to `SYNC_START` with matching `request_id` |
| `SYNC_BATCH (0x22)` | `batch_id u64`, `status u16`, `body[≤256 KiB]` | Unsolicited opaque Sliding Sync response; at most 2 queued/unacked, `batch_id` strictly increasing |
| `ERROR (0x23)` | `code u16`, no body | Response/error for a `request_id`; reasons are static codes only (no upstream body, no secret) |
| `PONG (0x24)` | empty | Response to `PING` |

Error codes are numeric and stable (e.g., `E_PROTOCOL`, `E_FRAME_TOO_LARGE`,
`E_PATH_NOT_ALLOWED`, `E_EGRESS_BLOCKED`, `E_DNS`, `E_CONNECT`, `E_TLS`,
`E_HTTP`, `E_REDIRECT`, `E_RESPONSE_TOO_LARGE`, `E_QUEUE_FULL`, `E_BUSY`,
`E_SYNC_STATE`, `E_AUTH_REQUIRED`, `E_TIMEOUT`). No error message ever echoes a
request body, header, token or response body.

Concurrency model: full-duplex framed multiplexing by `request_id` so the
Sliding Sync loop in net can be waiting on a long-poll while core sends
crypto outgoing requests (`/keys/upload`, `/keys/query`, `/keys/claim`,
`/sendToDevice`) and verification events. Core has a bounded I/O reader/writer
around the IPC descriptor feeding its tokio current-thread engine; net has an
IPC reader loop, a writer lock, a small bounded pool (at most 2 concurrent
control HTTP workers + 1 sync worker). Before implementation we verify on
VioletOS that concurrent read+write on the IPC stream works; **fallback** if it
does not: strict single-outstanding request/response with the same message
types (`SYNC_BATCH` delivered as the response to a `SYNC_POLL` request), no
VioletOS change required. In either model there is at most one message being
reassembled/written at a time per direction, bounded queues, and `E_BUSY`
rather than unbounded buffering.

### 3.3 HTTP endpoint allow-list and request/response handling (indigo-net)

Net accepts only exact endpoints (no query strings, fragments, `%`, `..`, `//`,
backslashes, control bytes, `@`), and validates dynamic segments strictly
(`m.room.encrypted` / `m.key.verification.*` event types, room IDs of the form
`!local:server` with allowed charset, transaction IDs `[A-Za-z0-9._-]{1,64}`):

- `GET /_matrix/client/versions`
- `POST /_matrix/client/v3/login` (attempt `m.login.password`; body built by core)
- `GET /_matrix/client/v3/account/whoami` (token restore validation)
- `POST /_matrix/client/v3/keys/upload`, `/keys/query`, `/keys/claim`
- `PUT /_matrix/client/v3/sendToDevice/{eventType}/{txnId}` (eventType in
  `m.room.encrypted`, `m.key.verification.*`)
- `PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}` with
  eventType `m.room.encrypted` (and verification types if used in-room)
- Sliding Sync is **not** callable through `HTTP_REQUEST`; it is only driven
  internally by net's `SYNC_*` engine at
  `POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync`
  (MSC4186 / simplified Sliding Sync). **`pos` and `timeout` are QUERY-string
  parameters** (`?timeout=<ms>&pos=<opaque cursor>`; `timeout` decimal
  milliseconds ≤ 5000, QEMU tests ≤ 1000 ms; `pos` absent on the first
  request and then URL-encoded, bounded `MAX_NEXT_POS = 1024`); the JSON body
  carries only the bounded subscription config (`lists`, `room_subscriptions`,
  `extensions`) and **a body `pos` is never sent** (Agent E's real Synapse
  1.167.1 validation showed a body `pos` is ignored by Synapse and returns
  immediately, while query `timeout` and `pos` perform the long-poll;
  `$HOME/indigo-agent-e/docs/test-homeserver-validation.md`). Every
  Sliding Sync list entry must include `required_state` (Synapse 1.167.1
  answers 400 `M_MISSING_PARAM` `'.lists.all.required_state'` without it;
  `required_state: []` is accepted, and minimal state uses
  `[["m.room.name",""],["m.room.encryption",""]]` or the truncated state
  needed). `room_subscriptions` is a map `{room_id: {timeline_limit: ≤8,
  required_state: [...]}}`. `SYNC_ACK.pos` — parsed by core from the opaque
  response (`pos` for simplified Sliding Sync, `next_batch` for classic
  `/sync`) — is the **sole cursor source of truth**: net stores only the
  `next_pos` from core's `SYNC_ACK` and uses it for the next request's query
  `pos`; net never invents, rewrites or takes a cursor from a response body
  itself.
- **Classic `/sync` fallback (explicit, fail-closed).** If the selected
  homeserver does not support the simplified Sliding Sync endpoint (for
  example it answers 404/405/M_UNRECOGNIZED to the MSC3575 path), net falls
  back to `GET /_matrix/client/v3/sync` (GET-only; Synapse 1.167.1 returns
  405 `M_UNRECOGNIZED` for POST) through the same bounded `SYNC_*` engine;
  nothing else about the protocol changes. Endpoint selection is
  explicit and fail-closed: the sync mode is chosen from a compile-time/test
  configuration (`sync_mode = msc3575 | classic_sync`, a `test-homeserver`-only
  option or a future explicit config file read by net); a runtime 404/405 on
  the first MSC3575 attempt selects classic `/sync` only for the pinned
  homeserver host, is logged as a boolean/code, and is never taken from a
  request-supplied host or environment variable. Net never contacts an
  arbitrary host: the host stays the compile-time pinned homeserver (or the
  test-only `/etc/indigo/test-config.json` host under `test-homeserver`).
  **Classic `/sync` is GET-only** (Agent E's real Synapse 1.167.1 validation:
  `POST /_matrix/client/v3/sync` returns **405 `M_UNRECOGNIZED`**; use
  `GET /_matrix/client/v3/sync?...` with `Authorization: Bearer <token>` and
  `Accept: application/json`). The classic request is bounded exactly like
  Sliding Sync and all parameters are in the **QUERY string**: `timeout`
  (decimal ms ≤ `MAX_SYNC_TIMEOUT_MS`, QEMU tests ≤ 1000 ms), `since` = the
  opaque cursor from the previous response / `SYNC_ACK.pos` (absent on the
  first request), and `filter` = URL-encoded minimal inline filter JSON
  (`presence: {not_types: ["*"]}`, `account_data: {types: []}`, `room:
  {timeline: {limit: ≤ MAX_TIMELINE_LIMIT}, state: {types:
  ["m.room.name","m.room.encryption","m.room.member"]}, ephemeral: {types:
  []}, account_data: {types: []}}`, `to_device: {limit: ≤
  MAX_TO_DEVICE_LIMIT}` or `{enabled: true, limit: ...}`). No request body is
  sent. Missing `to_device` / `device_lists` in a Synapse response are treated
  as empty (`{events: []}` / `{changed: [], left: []}`). Core's `SYNC_ACK`
  returns the response `next_batch` as the sole cursor (`SYNC_ACK.pos`); net
  never takes a cursor from a request or environment. The response body is
  forwarded byte-for-byte as opaque
  `SYNC_BATCH` chunks with the same `batch_id`/`status`/≤256 KiB bounds and
  `SYNC_ACK` `pos` model: `next_batch` is the opaque cursor core returns in
  `SYNC_ACK`. Core builds `EncryptionSyncChanges` from the classic response's
  `next_batch`, `to_device.events`, `device_lists.{changed,left}`,
  `device_one_time_keys_count` and `device_unused_fallback_key_types` (the
  last two mapped to the signed-curve25519 counts and unused fallback key
  list) plus bounded room timeline events (≤8 rooms × ≤8 events) and calls
  `receive_sync_changes` / `receive_sync_changes_msc4186` accordingly; it
  never persists room state. All size, timeout, queue cap, error-code
  (static, no upstream body) and backpressure rules above are unchanged.

`indigo-net/src/http.rs` is extended with a bounded HTTP/1.1 **request writer**
(method, path, `Host`, `Authorization` only when granted, `Content-Type:
application/json`, `Content-Length`, `Connection: close`, `Accept-Encoding:
identity`) and a bounded **response parser** supporting `Content-Length` and
`Transfer-Encoding: chunked` (strict chunk syntax/size), rejecting any 3xx
redirect (existing policy: never follow, never re-resolve), rejecting
`Content-Encoding` other than identity, and enforcing `MAX_HTTP_RESPONSE_BODY =
256 KiB` plus a small header cap. Every request uses the Stage 1 egress guard:
resolve once, validate every A/AAAA answer, pin the single IP, connect only to
that literal, re-check peer; `violetos-standin` stays QEMU-only and off in
default/release builds. Deadlines: DNS 5 s, connect 10 s, TLS 15 s, HTTP
headers/body 20 s, plus Sliding Sync long-poll timeout ≤ 5 s + 15 s grace and
an absolute per-request cap of 45 s.

TLS stays rustls 0.23 with ring, TLS 1.3 only, certificate + hostname
validation. Release/default builds trust only embedded `webpki-roots` and use a
compile-time pinned homeserver host. A **test-only cargo feature**
`test-homeserver` (on both crates, off by default, enabled only by the Stage 2
QEMU build script) allows: (a) reading `/etc/indigo/test-config.json`
(hostname, throwaway username/password, throwaway unlock passphrase, room ID,
canary message body), injected into the QEMU initfs from ignored `build/tmp`
via `VIOLET_INITFS_EXTRA`; and (b) additionally trusting `/etc/ssl/certs/
ca-certificates.crt` (or the test CA path in the config) alongside bundled
roots. The egress guard, TLS 1.3-only, hostname verification and redirect
refusal still apply. Release builds with the feature disabled never read the
file, never add a custom root, never take a host from the environment, and
never contact `matrix.org` with an account.

### 3.4 Sliding Sync minimal state in indigo-net

Net's `sync` engine owns:

- the Sliding Sync endpoint and request: URL
  `/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=<ms>&pos=<cursor>`
  with `timeout` ≤ 5 s and `pos` (absent on the first request, then the
  opaque `next_pos` from core's `SYNC_ACK`) **in the query string**;
  the JSON body contains only the bounded config: minimal lists
  (`{"all": {"ranges": [[0, 7]], "timeline_limit": ≤8, "required_state":
  [["m.room.name", ""], ["m.room.encryption", ""]]}}` or the bounded
  `list_ranges` from `SYNC_START`, always with `required_state`),
  bounded `room_subscriptions` map (≤8 rooms, each `{timeline_limit: ≤8,
  required_state: [...]}`), and `extensions: {to_device: {enabled: true,
  limit: ≤16}, e2ee: {enabled: true}}`. **A body `pos` is never sent** (real
  Synapse 1.167.1 ignores it; Agent E validation);
- `SYNC_ACK.pos` (from core's parsed response `pos` / classic `next_batch`)
  is the sole cursor source of truth; net stores only that value and uses it
  as the next request's query `pos`;
- a single in-flight sync request, a queue capacity of
  `MAX_QUEUED_SYNC_BATCHES = 2` batches / 512 KiB total, and a rule that net
  stops polling (backpressure) while the queue is full; batches are never
  dropped silently; a batch is sent once and awaits `SYNC_ACK`;
- `batch_id` monotonicity and `pos` length caps; on malformed state or
  `SYNC_START` without containing `pos=None` reset it fails closed with
  `E_SYNC_STATE`.

Net does **not** parse or store room events, timelines, message content,
sender trust or keys. The response body is forwarded byte-for-byte as opaque
chunks to core (which parses the JSON, updates its crypto state, decrypts
events, and returns `next_pos` in `SYNC_ACK`). Net keeps only `pos` (opaque
sync token) and the bounded subscription config.

## 4. indigo-core design

New modules in `indigo-core`:

- `protocol.rs` — v2 framing/messages/caps (shared semantics with net).
- `secret.rs` — existing `SecretBuffer` (zeroize + Drop); add `SecretString`
  for tokens/passphrases (Debug prints length only, no Clone without explicit
  copy).
- `store.rs` — encrypted store + session record + single-instance guard.
- `machine.rs` — `OlmMachine` creation (memory or `SqliteCryptoStore`),
  request/response plumbing (`outgoing_requests` ↔ `HTTP_REQUEST/
  HTTP_RESPONSE`), room event decrypt/encrypt, sync processing
  (`receive_sync_changes_msc4186`).
- `session.rs` — password login, token restore, session persistence/restore;
  the canonical `Session { homeserver, user_id, device_id, access_token }`.
- `verify.rs` — verification requests, SAS/emoji flow wrapper, explicit
  confirmation API, cross-signing status.
- `trust.rs` — conservative sender-trust evaluation and warning strings.
- `redact.rs` — allow-listed log-line builders; no body/key/token formatting.
- binary `src/bin/indigo-core.rs` — Stage 2 QEMU flow (keep Stage 1 checks).

### 4.1 OlmMachine and in-memory first (Checkpoint 1)

`OlmMachineBuilder::new(&user_id, &device_id).build()` gives the memory store
(`OlmMachine::new` equivalent, with error handling). Core creates identity and
one-time keys locally in memory, signs, produces outgoing key requests, and
never logs any key bytes (not even public identity keys: the log policy and
the secrecy test forbid key material in logs). All secret buffers use
`SecretBuffer`/`SecretString`/`zeroize`; `Debug`/`Display` on wrappers never
expose contents. Host tests cover: identity creation, sign/verify, outgoing
request shape, in-memory Olm/Megolm round trip between two machines, zeroization
of secret buffers, redaction of Debug output. QEMU run verifies the same in the
guest and reports no key material in the log.

**Checkpoint 1 implementation status (committed on `stage2-core`):**
- `indigo-core/src/machine.rs` implements `CoreMachine::new_in_memory`,
  `identity_presence` (booleans only), `create_one_time_keys`,
  `outgoing_requests` (bounded `OutgoingHttp` with zeroizing `SecretBuffer`
  bodies), `sign_verify_selftest`, and `in_memory_roundtrip` (key upload,
  `/keys/query` device-key exchange, `/keys/claim` one-time-key claim, Olm
  session, Megolm room-key share, `encrypt_room_event` /
  `decrypt_room_event` with `TrustRequirement::Untrusted`), exercised by
  `in_memory_probe` in the guest with a canary message body that is never
  logged and is wiped (`canary_zeroized=true`).
- `indigo-core/src/protocol.rs` and `indigo-net/src/protocol.rs` are
  byte-identical implementations of the v2 framing/message validation above
  (16-byte header, `MAX_FRAME_PAYLOAD=16384`, `MAX_CHUNK_DATA=16368`, strict
  pre-allocation validation, bounded payload layouts), each with the full unit
  test battery. Existing v1 framing stays in `framing.rs` for Stage 1.
- **Deviation note (outgoing request mapping; resolved in CP2 condition 5):**
  in ruma 0.18, `SendAccessToken::None` returns `MissingAccessToken` for
  endpoints whose metadata requires `AccessToken` (keys/upload, keys/claim,
  signature upload). Checkpoint 1 used `SendAccessToken::Always("")` to obtain
  a request shape; ruma serializes that as an invalid `Authorization: Bearer `
  header. Checkpoint 2 separates the paths completely:
  - shape extraction lives only in `machine.rs` (`ruma_shape_only` /
    `shape_only_from_http`), which destructures the `http::Request`, **drops
    all headers** and returns a `RequestShape`/`OutgoingHttp` with no auth
    fields (`OutgoingHttp::authorized` cannot be called without an explicit
    `RequestAuth`);
  - `indigo-core/src/auth.rs` defines `AccessToken` (non-empty visible-ASCII
    token, no whitespace/CR/LF/control/non-ASCII, ≤ 1017 bytes so
    `Bearer <token>` ≤ `MAX_TOKEN=1024`; zeroized; redacted Debug/Display) and
    `AuthorizedRequest`, which rejects empty/whitespace/bare-`Bearer` tokens
    with `AuthError` before any header or IPC body exists;
  - `indigo-core/src/protocol.rs` (byte-identical in `indigo-net`) rejects
    `HTTP_REQUEST`/`SYNC_START` auth grants that are not exactly
    `Bearer <non-empty visible-ASCII token>` (including `Bearer ` and
    whitespace variants), and `indigo-net/src/http.rs::build_request_head`
    emits `Authorization: <grant>` only after the same check;
  - host tests prove ruma's `Always("")` would produce `Bearer ` (the hazard),
    that our wrapper builds `Authorization: Bearer <token>` for a valid token
    and never emits an empty placeholder, and that both the ruma path and the
    real wire builder reject empty/whitespace/CR-LF/control/oversize tokens.
  The real bearer token is still attached only as the separate IPC auth grant
  at Checkpoint 3.
- **Stage 1 proof selection:** both crates expose a `stage1-proof` feature
  (off by default). `scripts/build-stage1-aarch64.sh` enables it (and
  `run_stage1.py` still passes under Rust 1.98.1); default builds
  (e.g. `scripts/build-stage2-cp1-aarch64.sh`) run the Stage 2 probe.
- **Full-duplex IPC verified in QEMU** at Checkpoint 1: both binaries use a
  reader thread plus a writer mutex over the single capability-scoped IPC
  stream, exchange PING/PONG concurrently in both directions, and transfer a
  20,000-byte (2-chunk) `SYNC_BATCH` followed by `SYNC_ACK` and `SYNC_STOP`;
  both processes exit 0. The sequential `SYNC_POLL` fallback is therefore not
  needed (kept documented above in case a future guest regression appears).

### 4.2 Encrypted-at-rest store (Checkpoint 2)

- Store: `SqliteCryptoStore::open_with_config(&SqliteStoreConfig::
  with_low_memory_config("/data/indigo-core/crypto")
  .passphrase(Some(unlock)).synchronous(Synchronous::Full)
  .journal_size_limit(2_000_000).cache_size(500_000))`. `with_low_memory_config`
  sets pool = physical CPUs (minimum 2), 500 KiB cache, 2 MiB journal limit.
  The store files live under `/data/indigo-core/crypto/` (owner-scoped by the
  VioletOS file bridge `path_rule`: only the `indigo-core` app reaches
  `/data/indigo-core`; another app's access returns `ENOENT`).
- Values/keys are encrypted by `matrix-sdk-sqlite`'s `StoreCipher`
  (XChaCha20-Poly1305 with keys derived from the passphrase). Schema/table
  names and row counts remain visible on disk; key/token/session contents do
  not.
- Session record: `/data/indigo-core/session.enc` written with
  `StoreCipher` (`StoreCipher::new()` exported with the same unlock passphrase
  and stored as `/data/indigo-core/session-key.enc`, or the cipher imported on
  restore), containing `user_id`, `device_id`, homeserver, access token (and
  any refresh token), wrapped as an encrypted JSON value. Writes are
  temp-file + `fsync` + `rename` (fsync via `/data` write-back through
  Storage); a wrong passphrase or tampered file fails closed with
  `E_STORE_UNLOCK`, never falling back to plaintext or a new identity.
- Single-instance guard (mandatory because `flock` is a no-op and `fcntl`
  locks always succeed on VioletOS): `/data/indigo-core/guard.lock/` is created
  with atomic `mkdir` (file bridge returns `EEXIST` if present). The winner
  writes a small fixed-format record and fsyncs it:
  `version=1`, `pid` (decimal), `instance_nonce` (128-bit random hex from
  `getrandom`), `boot_marker` (the volatile boot identity: a random 128-bit
  marker minted by VioletOS into `/tmp/.violet-boot` at each boot, or, if
  that file is missing/invalid, `CLOCK_BOOTTIME`-derived boot start timestamp
  in monotonic microseconds captured per instance), and `start_timestamp`
  (`CLOCK_BOOTTIME` ms at acquisition). `kill(pid, 0)` is only one input, never
  the sole rule. Rules:
  1. *Same boot* (lock's `boot_marker` equals the current boot marker, or both
     timestamps fall in the current monotonic boot window):
     - `kill(pid, 0)` succeeds (pid live) → **busy**, fail closed with
       `E_STORE_BUSY` without opening SQLite;
     - `kill(pid, 0)` returns `ESRCH` (pid dead) → **stale**, reclaimable under
       the cleanup marker below.
  2. *Different boot / reboot* (lock's `boot_marker` differs, or the current
     boot marker is missing/invalid and the lock's `start_timestamp` is newer
     than the current `CLOCK_BOOTTIME` start or its epoch is unreachable):
     - reclaimable as stale **only** under the O_EXCL `guard.cleanup` marker;
       otherwise fail closed (`E_STORE_BUSY`).
  3. *Missing/invalid boot marker or timestamp* (file unreadable, unparsable,
     wrong version, or no boot marker anywhere): fail closed (`E_STORE_BUSY`)
     until a cleanup marker is present; never treat unknown liveness as stale.
  4. *PID reuse / timestamp mismatch* (same boot and pid is live, but the
     lock's `start_timestamp` is earlier than the current pid's observed start
     or does not match the instance's recorded start within tolerance, or the
     pid belongs to a different app/owner): fail closed (`E_STORE_BUSY`); never
     reuse or steal a live PID's lock. A live pid whose `instance_nonce` is
     unreadable/mismatched is also treated as not-ours and fails closed.
  Reclaim path: create `guard.cleanup` with O_EXCL; re-read the stale lock
  record; remove the stale lock directory only if it still holds the same
  record (`pid`+`instance_nonce`+`boot_marker`) and is not the new lock;
  atomically `mkdir guard.lock` and write the new record + fsync; remove
  `guard.cleanup`; bounded retries (≤3). If `guard.cleanup` already exists or
  the record is invalid, fail closed (`E_STORE_BUSY`). Never relies on `flock`,
  `fcntl`, `MAP_SHARED` write-back, or OS file locks.
  **CP2 implementation refinements (committed in `indigo-core/src/guard.rs`):**
  - Record file: `/data/indigo-core/guard.lock/record`, fixed 5-line ASCII
    format (`version=1`, `pid`, `instance_nonce`, `boot_marker`,
    `start_timestamp_ms`), ≤512 bytes, written via temp file + fsync + rename
    + directory fsync; strict parse rejects wrong version/leading zeros/
    CR/extra lines/non-lowercase-hex/zero or implausibly large timestamps.
  - Boot marker: VioletOS at `262b9f2a` does not mint `/tmp/.violet-boot`, and
    its `/tmp` policy denies dot-names to indigo-core, while `/tmp` itself is
    a volatile in-memory layer cleared at reboot. CP2 therefore reads a valid
    `/tmp/.violet-boot` if one is ever present, else atomically mints
    `/tmp/indigo-boot` (`O_CREAT|O_EXCL`, 128-bit random hex from
    `getrandom`, first use per boot). Same boot → identical marker across all
    instances/children; reboot → new marker. A corrupt/unreadable marker
    fails closed (`boot_marker_invalid`/`boot_marker_unreadable`). The
    `CLOCK_BOOTTIME` timestamp (`rustix::time`, ms) still drives the
    future-timestamp and PID-reuse rules.
  - PID-reuse check: on VioletOS `/proc/<pid>/stat` for another process is not
    exposed, so the real environment's observed-start observer returns `None`
    and liveness (`kill(pid, 0)`: 0/EPERM live, ESRCH dead, other = ambiguous
    busy) is combined with the boot marker and timestamp window; on Linux
    hosts the observer reads `/proc/<pid>/stat` + `/proc/stat btime` and a
    live PID whose observed start is later than the lock timestamp + 5 s
    tolerance fails closed as `pid_reuse`. Unit tests inject the observer to
    cover same-boot live, dead-PID same-boot reclaim, different-boot/reboot
    reclaim under cleanup marker, PID reuse, future/invalid timestamps,
    missing/corrupt marker, missing/corrupt guard record/file, cleanup-marker
    present/absent, and injected rename/unlink/rmdir/fsync faults; a real
    temporary-directory integration test covers real mkdir/O_EXCL/fsync/kill.
- Crash-restart semantics (resolved at CP2): SQLite's default WAL `-shm` is a
  `MAP_SHARED` mapping of an ordinary `/data` file; VioletOS copies
  ordinary-file mappings into private app pages and does not share/write them
  back. **Observed failure in QEMU (WAL build):** the first fresh open failed
  at boot 1 before any write iteration with
  `store_open_fail code=E_STORE_CORRUPT reason=db_migration`,
  `OpenStoreError::Migration(...)` displaying
  `Failed to run migrations: disk I/O error` (SQLite `SQLITE_IOERR`) because
  the `-shm` WAL index is private per connection.
  **Resolution (per the planned fallback):** `vendor/matrix-sdk-sqlite`
  (matrix-sdk-sqlite 0.21.0, Apache-2.0) is a minimal vendored copy whose only
  behavioural change is `initialize_store` creating new databases with
  `PRAGMA journal_mode = DELETE` (rollback journal) instead of `wal`; the
  public `SqliteCryptoStore`/`SqliteStoreConfig` API is unchanged and
  `synchronous=FULL`, 500 KiB cache and 2,000,000 B journal limit still come
  from the config. SQLite's rollback journal is ordinary sequential file I/O
  (no `MAP_SHARED`), so the file bridge writes it back, `fsync` at commit is
  durable, and after a real SIGKILL SQLite performs hot-journal rollback to
  the last committed transaction. Host tests assert the main DB header bytes
  18/19 are `1,1` (legacy rollback journal / DELETE).
- CP2 QEMU crash/reboot evidence (full log in `stage2-cp2-boot1-guest.log`,
  `stage2-cp2-boot2-guest.log`): 5 SIGKILL iterations mid-write (child killed
  with signal 9; guard inspected `same_boot=true pid_dead=true stale=true
  reason=same_boot_dead`; reclaimed via O_EXCL cleanup marker; store reopened;
  identity matched; Megolm ratchet usable; recovered counters 1..5 matching
  each iteration's killed progress); `/data/indigo-core` file digests
  (`crypto/matrix-sdk-crypto.sqlite3` 184320 B, `session.enc` 1091 B,
  `session-key.enc` 320 B, `guard.lock/record` 136 B) are byte-identical
  between boot 1 final digests and boot 2 pre-open digests after QEMU teardown
  and a new boot; boot 2 sees `/tmp` cleared, different boot marker,
  `reason=different_boot` stale lock, reclaims via cleanup marker, restores
  the encrypted session and same identity, and `/data` plaintext scans for
  token/passphrase/canary/public-key needles report 0 hits in both boots.
- Measurements: binary bytes + SHA-256 + `elf_check.py` (PIE/RELRO/W^X) and
  guest `/dev/violet/sys memory` app pages (`indigo-core=NNNN KiB`) before
  (Checkpoint 1 memory/Stage 1 baseline) and after enabling the store, compared
  with the 25 MB binary and 80 MB RSS budgets; `cargo tree` and `cargo audit`
  reported for the final lockfile.

### 4.3 Login and encrypted session restore (Checkpoint 3)

- Password login: with the test-only feature, core reads throwaway credentials
  from `/etc/indigo/test-config.json` (injected from ignored build/tmp); in
  production the same `login_password(user, password)` API would be fed by
  ui-shell later. It zeroizes the password after building the JSON body, sends
  `HTTP_REQUEST POST /_matrix/client/v3/login` with the login body, parses
  only `user_id`, `device_id`, `access_token` (plus optional refresh token) in
  core, wipes the raw response buffer, builds the `OlmMachine` for that
  user/device, persists the session encrypted, uploads device keys via
  `outgoing_requests`, and clears any one-time keys after `mark_request_as_sent`.
- Token login / token restore: given an access token, core validates it via
  `GET /account/whoami` through indigo-net (the only auth is the bearer grant
  in the `HTTP_REQUEST` frame), matches the stored session, opens the
  encrypted store with the unlock passphrase, and restores the same
  `OlmMachine` (same device identity keys/ratchet state). A new token without
  a matching stored session can create a fresh session only after an explicit
  command, never silently reusing old keys.
- Never contacts `matrix.org`; the test-only host/CA feature is required to
  reach the local throwaway homeserver via `VIOLET_NET_HOSTS` mapping. If the
  local Synapse/Conduit binary cannot be started in this environment, the real
  homeserver check is reported **UNVERIFIED** with the exact blocker and host
  tests still cover login JSON/response parsing and the IPC exchange against a
  bounded local TLS test server. Accounts are throwaway only; credentials
  stay under ignored `build/tmp` (0700/0600) and never in logs.

### 4.4 Sync processing (Checkpoint 4)

**Implementation note (CP4, landed):** the CP4 guest uses the classic
`GET /v3/sync` path through `indigo-net` (GET-only allow-list with bounded
query parameters and a 256 KiB response cap), parses the minimal sync
response in `indigo-core/src/sync.rs` (body wiped), persists `next_batch` in
the encrypted crypto store, and processes to-device/device-list/OTK fields
through `OlmMachine::receive_sync_changes`. The `SYNC_START`/`SYNC_BATCH`
Sliding Sync engine described in this section was not used for CP4; see §12.

Design (as originally written): core starts `SYNC_START` (minimal subscription + sync-session bearer grant),
then on each `SYNC_BATCH` parses the ≤256 KiB JSON with `serde_json` bounds
(recursion limit default 128), extracts only: to-device events, changed device
lists, one-time-key counts/unused fallback types, room timelines (≤8 rooms,
≤8 events/room as configured), calls
`OlmMachine::receive_sync_changes_msc4186` and `decrypt_room_event` for
encrypted timeline events, evaluates sender trust (Section 4.5), drops/zeroizes
plaintext event buffers after classification, and sends `SYNC_ACK` with the
response `pos` (≤1024 bytes) so net can poll again. No room/event history is
persisted and no UI view models are produced in Stage 2. Counts logged:
rooms/events processed, decrypted, unable-to-decrypt, unverified senders —
never bodies, event JSON, keys or tokens.

### 4.5 Verification, cross-signing and trust (Checkpoint 5)

**Implementation note (CP4, landed):** `indigo-core/src/sas.rs` implements the
explicit-only SAS state machine with SAS simulation (see #13):
`m.sas.v1` `curve25519-hkdf-sha256` key agreement via vodozemac (ephemeral
X25519 DH + HKDF-SHA256, 7-emoji/3-decimal derivation, explicit `confirm()`,
mismatch or timeout -> Unverified); `indigo-core/src/trust.rs` provides
conservative explicit-only device/cross-signing classification. The CP4 QEMU
guest runs matching and mismatch SAS scenarios between two in-guest `SasSession`
instances using the live-authenticated user/device identity. The Matrix
`m.key.verification.*` to-device wire transport and an independent
second-device SAS handshake are not exercised (UNVERIFIED; see §12).

Design (as originally written): verification requests (`m.key.verification.request` / `.ready`) arrive as
  to-device events through sync; core exposes an API to inspect pending
  requests (`get_verification_requests`, request `flow_id`), accept a request
  explicitly, start SAS (`start_sas`) with explicit method acceptance, and
  drive the SAS events (`accept`, `key`, `mac`, `done`) by receiving them via
  sync and calling the machine's verification handling. Emoji are exposed
  from `Sas::emoji()` / `emoji_index()` as a 7-emoji presentation value to the
  caller/UI shell later; they are never logged.
- **Never auto-trust / never auto-confirm:** the machine's verification
  handlers run only through explicit core API calls for user actions; there is
  no automatic `confirm()` on receiving a `key`/`mac` event, no automatic
  acceptance of requests, and no automatic `verify_device`/trust marking.
  SAS confirmation requires the explicit `confirm_sas(flow_id)` API (driven in
  tests by a deterministic "user pressed confirm" step, never by a timer or
  network event). Cross-signing bootstrap (`bootstrap_cross_signing`) is an
  explicit command, not automatic at login; `cross_signing_status()` reports
  master/self-signing/user-signing key presence and is logged as booleans only.
- Sender trust evaluation (`trust.rs`) is conservative: a sender is `Verified`
  only when the sending device is verified (`Device::is_verified()`) or
  cross-signed by a verified user identity (`is_cross_signed_by_owner()` with
  `UserIdentity::is_verified()`), and the event decrypted successfully; every
  other case yields `Unverified { user_id, device_id }` or `UnknownDevice`
  with a clear human-readable warning (e.g. `unverified sender @alice:hs
  device DEVICE: not verified`). Decryption uses
  `TrustRequirement::Untrusted` so events from unverified devices can be
  shown with the warning rather than silently trusted or dropped; no
  first-use trust is granted. Tests cover: unverified sender always warned,
  verified after explicit SAS confirmation only, hostile/unknown device keys
  never flip trust, cross-signing status reported accurately.

## 5. Logging and guest-log secrecy (Checkpoint 6)

Policy: neither binary logs tokens, passwords, passphrases, access tokens,
refresh tokens, Olm/Megolm/cross-signing key material (public or private),
one-time keys, verification emoji/SAS values, event JSON, decrypted message
bodies, or raw HTTP bodies/headers. Log lines are built only from an
allow-list: stage markers, capability booleans, errno/exit/error codes, byte
counts/lengths, HTTP status, TLS version, bounded counts (rooms/events/keys
counts as numbers), trust verdict category, flow IDs, device/user IDs (IDs,
not keys), and `zeroized=true`-style booleans. No `tracing` subscriber is
installed, so matrix-sdk-crypto's internal `tracing` events produce no output
(and its `#[instrument(skip_all)]` annotations are kept); our own log macros
only take pre-validated non-secret fields.

Test (design: `run_stage2.py`; implemented in CP4 as `run_stage2_cp4.py`
+ host tests): the QEMU harness samples the 4 KiB Open
Runtime log ring frequently (e.g. every 50 ms) into an accumulated buffer so
rotation cannot hide a leaked line, then asserts that none of the following
canary values appears anywhere in the guest log: throwaway account password,
unlock passphrase, access token (from the generated credentials or test
server), refresh token if any, the decrypted canary message body (a unique
throwaway string sent/received in the test), public device identity keys
(fetched from the test homeserver `/keys/query`), and any key/token-like
base64 field from the raw events. Host unit tests additionally format every
log/error/debug structure with canary secrets and assert the output does not
contain them. If the test log ring loses content between samples, that is
reported as a limitation; the harness also keeps total app output small so
the ring never loses an entire window silently.

## 6. THREAT_MODEL.md updates (Checkpoint 6, with incremental notes)

- Map the names: **`indigo-core` = crypto-core**, **`indigo-net` =
  net-worker**, **`indigo-ui` = ui-shell** throughout `THREAT_MODEL.md`
  (sections 1, 3, 4, 5, verdict).
- Record the new Stage 2 controls and evidence (per checkpoint: hashes,
  sizes, RSS, QEMU log lines, tests), the toolchain pin change (Rust 1.98.1,
  matrix-sdk-crypto/sqlite/store-encryption 0.21.0, cargo audit result), the
  encrypted store + single-instance guard, the residual transport exposure of
  login credentials/bearer token to net-worker, the WAL/`-shm` crash-recovery
  evidence or fallback, absence of auto-trust, log secrecy test result, and
  the frozen Stage 2 state.
- Keep the residual Open Runtime TCB limit and the **open Fogona handset
  gate** explicitly open (QEMU results never clear it).

## 7. Checkpoint plan and evidence to report (historical process)

At design time each checkpoint was committed on `stage2-core` with no
merge/push and a stop-and-report. Stage 2 has since been landed and pushed on
`main` (`8088c7fa736e2cffb98214be139acda637cef84f`); CP5/CP6 scope was folded into CP4 (see §12). Per
checkpoint report: commit hash,
exact commands, host + QEMU tests, QEMU guest log excerpt, binary sizes and
SHA-256s, `elf_check.py` result, guest RSS vs 25 MB binary / 80 MB RSS
budgets, `cargo tree` summary and `cargo audit`, and any blockers/UNVERIFIED
items.

| Checkpoint | Work | Primary checks |
| --- | --- | --- |
| 0 | This design; pin Rust 1.98.1 (`rust-toolchain.toml`, CI `RUST_TOOLCHAIN`, workspace MSRV) | design review; scratch lockfile audit (0 vulns) |
| 1 | `OlmMachine` in-memory in `indigo-core`, secret wrappers/zeroize, protocol v2 framing + allow-list + unit tests, Stage 1 re-test under 1.98.1, QEMU run | host tests; QEMU in-memory crypto run; sizes/hashes/RSS; cargo tree/audit/`--locked` build |
| 2 | `SqliteCryptoStore` + `StoreCipher` low-memory config on `/data/indigo-core`, session record, single-instance guard, crash-restart test, before/after size and RSS | host store tests + crash test; QEMU store/crash/restart; on-disk ciphertext contains no plaintext canaries; audit/tree/size/RSS |
| 3 | Password/token login and encrypted session restore through `indigo-net` against the local throwaway test homeserver (`test-homeserver` feature, test CA/host, never matrix.org) | host protocol tests; start test homeserver (or report UNVERIFIED blocker); QEMU login → store → restart → restore; wrong passphrase fails closed; no secrets in logs |
| 4 | Sliding Sync engine in `indigo-net`, minimal state, bounded queues/backpressure, core sync processing/decryption | host sync queue/state tests; QEMU Sliding Sync against test homeserver with throwaway room; bounded queue test |
| 5 | SAS/emoji verification, cross-signing status, unverified-sender warnings, never auto-trust | host verification/trust tests (including hostile/untrusted cases); QEMU verification flow if a second test device is available, otherwise protocol-level tests + explicit UNVERIFIED note |
| 6 | Guest-log secrecy test; `THREAT_MODEL.md` mapping and Stage 2 record | accumulated guest-log canary scan; host redaction tests; docs review; final report |

**Implementation note (post-CP4):** CP3 landed login/session restore; CP4
delivered minimal sync parse/persist, SAS simulation (see #13), explicit-only
trust and guest-log secrecy. The remaining CP5/CP6 scope was folded into CP4;
Stage 2 ends at CP4 (`main` `8088c7fa736e2cffb98214be139acda637cef84f`).

## 8. Does any step need a VioletOS change?

**No VioletOS change is required by this design.** Stage 2 uses only existing
VioletOS capabilities: the `262b9f2a` capability-scoped IPC channel, boot-image
manifest grants (unchanged), `/dev/violet/ipc` peer identity, `/data/indigo-core`
owner-scoped file bridge paths, `fsync`/`rename`/`mkdir`/`O_EXCL`/`kill`,
`getrandom`, threads, Tokio epoll/eventfd/futex, and rustls TLS 1.3 with the
existing egress guard.

Assumptions to verify on QEMU (not changes; if any fails I stop and report
before working around it unless the workaround is purely in Indigo):

1. Concurrent read+write on the IPC stream (full-duplex) works; if not, use
   the documented sequential fallback (`SYNC_POLL`) with the same protocol.
2. `mkdir`/`O_CREAT|O_EXCL` are atomic through the file bridge and
   `kill(pid, 0)` reports dead PIDs as expected for the single-instance guard.
3. SQLite WAL/`-shm` recovery after a killed writer on `/data/indigo-core`
   works; if not, patch matrix-sdk-sqlite to `journal_mode=DELETE` inside
   Indigo (application-level, no VioletOS change).
4. `/data` write-back/fsync/rename behave for `/data/indigo-core` files up to
   the store's size (file bridge heap 12 MiB bound noted; keep store small in
   Stage 2 tests).

If any Stage 2 requirement turns out to need a VioletOS change, I stop and
report it rather than modifying VioletOS.

## 9. Open items / UNVERIFIED at Checkpoint 0 (historical)

Resolved later: QEMU CP1–CP4 runs, test homeserver validation and Stage 2
implementation are summarized in §10–§12 and `docs/test-homeserver-validation.md`.

- QEMU run, binary sizes/hashes, RSS, cargo tree/audit for the real Stage 2
  binaries: **UNVERIFIED** until Checkpoints 1–2 (scratch lockfile audit only).
- Real Synapse/Conduit test homeserver availability in this environment:
  scripts are from `test-infra`; no server binary is installed and their
  startup against a real server is **UNVERIFIED**; will attempt the
  documented venv install at Checkpoint 3, otherwise report blocker and keep
  the homeserver check UNVERIFIED.
- Sliding Sync endpoint support on the installed test homeserver
  (`/_matrix/client/unstable/org.matrix.simplified_msc3575/sync`) and
  second-device SAS flow end-to-end: **UNVERIFIED** until Checkpoints 4–5.
- WAL crash recovery, single-instance guard atomicity and full-duplex IPC in
  the guest: **VERIFIED at CP1/CP2** (full-duplex IPC in CP1; single-instance
  guard + crash recovery resolved with DELETE journal mode in CP2; WAL itself
  is **UNVERIFIED/unsupported** on VioletOS `/data` with the exact failure
  signature recorded in section 4.2).
- Full `cargo test --workspace` on macOS has a pre-existing Stage 1 issue
  (`rustix::net::SocketFlags::CLOEXEC` is not available on Apple targets in
  `indigo-net`'s Linux-targeted binary); host tests for this work target the
  crates' portable modules and Linux/AArch64 builds as recorded in prior
  stages.
- Fogona handset gate: **OPEN** (unchanged).


## 10. Checkpoint 1 evidence summary (historical commit)

- Host: `cargo test --locked --workspace` passes (indigo-core 17 tests,
  indigo-net 23 tests, protocol v2 suites in both crates, manifest guard
  intact; the pre-existing macOS workspace test issue is resolved by the
  `cfg`-guarded `ACCEPT_FLAGS` in the Stage 1 binary wrapper).
- Lockfile: `Cargo.lock` regenerated under Rust 1.98.1 (259 packages);
  `cargo audit --file Cargo.lock` reports 0 vulnerabilities, 0 warnings;
  `cargo tree --locked --target aarch64-unknown-linux-musl --edges normal -p
  indigo-core` shows 168 unique package names / 170 name-version pairs, max
  depth 16 (`matrix-sdk-crypto 0.21.0`, `ruma 0.18.0`, `vodozemac 0.12.0`,
  `tokio 1.55.0`, `serde_json 1.0.157`, `zeroize 1.9.2`), no HTTP/TLS/socket
  dependency in `indigo-core`.
- AArch64 static-PIE binaries built with `--locked`; both pass
  `tools/elf_check.py` with `arch=aarch64` (PIE, RELRO sealed, no W^X or
  loader problems).
- QEMU Stage 2 CP1 run: full-duplex PING/PONG + multi-chunk SYNC_BATCH passed;
  `olm_in_memory` all-boolean checks passed; `indigo-core` guest memory
  reported; both apps exited 0. Saved guest log scanned for the canary body,
  token/password keywords and key-like base64 material: none present.
- QEMU Stage 1 re-test under Rust 1.98.1: `scripts/build-stage1-aarch64.sh` +
  `run_stage1.py` pass with the original expected lines (network_denied EACCES,
  egress blocked targets, peer identity ok, TLS 1.3 proxy status=200,
  has_versions, zeroized=true, both exit 0).
- `UNVERIFIED` at this checkpoint: SQLite store/StoreCipher (CP2), classic
  `/sync` fallback against a real homeserver, login/token restore (CP3),
  Sliding Sync against a homeserver (CP4), SAS/cross-signing (CP5), guest-log
  secrecy harness with real homeserver credentials (CP6). Fogona handset gate
  remains **OPEN**.


## 11. Checkpoint 2 implementation status and evidence (historical; committed on `stage2-core`)

- **Store:** `indigo-core/src/store.rs` opens the encrypted
  `SqliteCryptoStore` at `/data/indigo-core/crypto` with
  `SqliteStoreConfig::with_low_memory_config(...)`
  `.passphrase(Some(unlock))` `.synchronous(Synchronous::Full)`
  `.journal_size_limit(2_000_000)` `.cache_size(500_000)`. Unlock passphrase
  is read from a bounded test-only file (`/etc/indigo/cp2-unlock`, injected
  from ignored `build/cp2/unlock.txt`, generated randomly, never logged) into
  a zeroizing `SecretString`. Wrong passphrase fails closed with
  `E_STORE_UNLOCK`; corrupt DB fails closed with `E_STORE_CORRUPT`; no
  plaintext fallback. `OlmMachine` built with the store restores the same
  `user_id`/`device_id` identity keys and Megolm ratchet across reopen and
  reboot (identity compared via a non-reversible SHA-256 fingerprint stored
  only encrypted in `session.enc`; never logged).
- **Session record:** `/data/indigo-core/session-key.enc` (`StoreCipher`
  export encrypted with the unlock passphrase) and
  `/data/indigo-core/session.enc` (encrypted JSON with `user_id`, `device_id`,
  `homeserver`, canonical access token, identity fingerprint). Both written
  with temp + fsync + rename + directory fsync. Missing, incomplete, tampered
  or wrong-passphrase restore fails closed (`E_STORE_MISSING` /
  `E_STORE_CORRUPT` / `E_STORE_UNLOCK`); a fresh create refuses to overwrite
  existing session state. On VioletOS `/data/indigo-core` is owner-scoped by
  the file bridge `path_rule` (only `indigo-core` reaches it; other apps get
  `ENOENT`); the bridge has no POSIX mode bits, which is documented rather
  than chmod'd.
- **Single-instance guard:** implemented per §4.2 with the refinements above;
  no `flock`/`fcntl`/`MAP_SHARED` reliance; every ambiguity fails closed with
  `E_STORE_BUSY`/`E_STORE_IO`. Host tests cover all listed cases plus a real
  temporary-directory integration test. In QEMU boot 1 creates the lock and
  volatile `/tmp/indigo-boot` marker; boot 2 observes `/tmp` empty, mints a
  new marker, sees the boot-1 lock as `same_boot=false reason=different_boot`,
  and reclaims it only via the O_EXCL `guard.cleanup` marker.
- **Condition 5 (empty bearer):** as described in §4.1; ruma
  `SendAccessToken::Always("")` produces `Authorization: Bearer ` in a unit
  test, while `AccessToken`/`AuthorizedRequest`, protocol
  `validate_auth_grant`/`encode_http_request_body`, and
  `indigo-net/src/http.rs::build_request_head` reject empty, whitespace,
  `Bearer `, CR/LF/control, non-ASCII and oversize tokens before any header.
  CP1's shape extraction is isolated in `ruma_shape_only` /
  `shape_only_from_http` (headers dropped; shape has no auth).
- **Build/feature selection:** `indigo-core`/`indigo-net` have a `cp1-proof`
  feature selecting the CP1 probe; default builds run the CP2 probe in core
  and an idle egress-guard self-test in net (no network requests in CP2).
  `scripts/build-stage1-aarch64.sh`, `scripts/build-stage2-cp1-aarch64.sh`,
  `scripts/build-stage2-cp2-aarch64.sh` all point
  `CFLAGS_aarch64_unknown_linux_musl` at the VioletOS musl 1.2.5 sysroot
  (`--sysroot`, `-isystem include`) for bundled SQLite C compilation.
  `scripts/package-stage2-cp2-aarch64.sh` packages the CP2 image with the
  throwaway unlock file.
- **QEMU reboot/write-back mechanism:** `run_stage2_cp2.py` creates a
  persistent image directory `build/cp2/image` (symlinks to qemu64.bin,
  qemu64.json, initfs.cpio) so `tools/run.py`'s `IMAGE/stopwatch.disk`
  (16 MiB QEMU disk with its 2 MiB data volume) persists across two sequential
  `run.main()` invocations; no VioletOS source change. Boot 1 saves digests,
  boot 2 compares them before opening SQLite. Full saved guest logs
  `stage2-cp2-boot1-guest.log` / `stage2-cp2-boot2-guest.log` are scanned for
  the CP1/CP2 canary bodies, unlock passphrase, token prefix and
  `Authorization: Bearer`: 0 hits.
- **CP2 measurements (this commit):** see report/commit — AArch64 static-PIE
  `indigo-core` 3,424,232 B (SHA-256
  `8ca1ce494a41179ec2acb1f5eb0fffce5ba3ab7a3c5f3bd7f63a6c84159e91a5`) /
  `indigo-net` 319,920 B (SHA-256
  `653820bf92ece84784387a0fc8702c1a2d25f2b61b589aa0ed8cfd2324288d0b`)
  (both `elf_check.py` PIE, loads), well under the 25 MB binary budget; guest
  `self_kib` before-store 3416 KiB and after-store 3528 KiB (boot 1) /
  3504 KiB (boot 2) vs CP1 baseline 2128 KiB, far below the 80 MB RSS budget;
  `Cargo.lock` 284 packages, `cargo audit --file Cargo.lock` exit 0 with 0
  vulnerabilities and 0 warnings, `cargo tree` for `indigo-core` (aarch64
  normal edges) 194 unique package names / 197 name-version pairs, no
  reqwest/hyper/rustls/native-tls/openssl/socket
  crate and tokio features limited to rt/sync/time/fs/macros (no `net`);
  `http` (types only, no client/TLS/socket I/O) appears via matrix-sdk-base
  required by the official `crypto-store` feature.
- **UNVERIFIED / notes:** WAL journal mode itself is not usable on VioletOS
  `/data` (documented failure above; DELETE mode is the supported CP2 path).
  `pid_start_ms` is `None` on VioletOS (no other-PID `/proc`); the guard
  fails closed on live/unknown PIDs and uses boot marker + timestamp checks
  there. `/etc/indigo/cp2-unlock` is a throwaway test-only initfs file (0600
  on the host, 0644 in the test cpio); production credentials stay out of
  initfs. At CP2 closeout, Checkpoints 3–6 remained unimplemented/UNVERIFIED;
  they were completed in CP3/CP4 (see §12). Fogona handset gate remains
  **OPEN**.

## 12. Checkpoint 3–4 implementation status and closeout (Stage 2 complete)

Landed on `main`: **`8088c7fa736e2cffb98214be139acda637cef84f`** (pushed). The CP4 and CP3 commits are pre-rewrite commits, no longer available.

- **CP3 — login and encrypted session restore:** password/token login through
  `indigo-net` over capability-scoped IPC against the local throwaway test
  homeserver (TLS 1.3 via `test-homeserver` feature + local test CA, never
  `matrix.org`); encrypted `StoreCipher` session persist/restore; live
  incremental sync request; wrong passphrase fails closed (`E_STORE_UNLOCK`);
  `/data` write-back verified across a two-boot QEMU round-trip.
- **CP4 — sync, SAS simulation (see #13), explicit-only trust:**
  - minimal classic `GET /v3/sync` parse (bounded; response body wiped) with
    `next_batch` persisted in the encrypted crypto store; initial and
    incremental `since=` sync in the QEMU guest; to-device/device-list
    processing through `OlmMachine::receive_sync_changes`;
  - `/keys/query` cross-signing status (`cross_signing_complete=false` on the
    throwaway account);
  - SAS simulation (see #13): `m.sas.v1` `curve25519-hkdf-sha256` via
    vodozemac (ephemeral X25519 + HKDF-SHA256, 7 emoji/3 decimal,
    HKDF-HMAC-SHA256 MAC);
  - explicit-only confirmation: matching SAS -> Verified; mismatch/timeout ->
    abort -> Unverified; no auto-confirm;
  - QEMU two-boot round-trip: verified device trust and `next_batch` survive
    reboot; wrong passphrase rejected; guest-log secret scans and `/data`
    plaintext scans report 0 hits.
- **Verification:** AC1–AC8 met. Suites: **indigo-core 69, indigo-net 33**
  (0 failed). `Cargo.lock` unchanged (284 packages; `cargo audit` 0
  vulnerabilities). Toolchain pin unchanged: Rust 1.98.1, matrix-sdk-crypto/
  sqlite 0.21.0, ruma 0.18.0.
- **Limitations / UNVERIFIED:** CP4 SAS ran between two in-guest `SasSession`
  instances using the authenticated device identity, not an independent
  second Matrix device over live to-device transport; the live test
  homeserver returned 0 queued to-device events and 0 device-list changes
  (covered by host tests `machine::tests::custom_string_and_sync_processing_roundtrip`
  and `sync::tests::parses_minimal_sync_and_wipes_body`). The optional
  post-merge host smoke was skipped because the throwaway test homeserver
  state had been purged; host live `/sync` + `/keys/query` verification had
  passed earlier at CP4 implementation (`cargo xtask homeserver cp4-verify`).
  Fogona handset gate remains **OPEN**.
- **Next milestone:** Stage 3 — Radio-Resilient Sync & Offline Queue
  (backoff+jitter, encrypted outbound queue, idempotent `txn_id`, caps on
  buffers/media cache, default-off previews/receipts/avatars), to be opened
  from a real Stage 3 spec document (not an inferred checkpoint).

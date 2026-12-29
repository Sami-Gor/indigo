# Stage 3 design — Radio-Resilient Sync & Offline Queue

- **Status:** Approved (implementation baseline)
- **Base commit:** `8088c7fa736e2cffb98214be139acda637cef84f` (`main`)
- **Author:** Indigo engineering (goose draft)
- **Date:** 2026-12-23
- **Reviewers:** Approved by project owner

Stage 3 builds on the complete Stage 2 client (CP0–CP4: auth, E2EE, encrypted
`SqliteCryptoStore`, minimal sync, SAS simulation (see #13), explicit-only
trust and cross-signing status). It does not alter Stage 2 crypto primitives: SAS remains
vodozemac X25519 + HKDF-SHA256 + SAS MAC, and Olm/Megolm continues to be owned
by `indigo-core`.

## 1. Scope and non-goals

Stage 3 makes sync and sending survive Radio-bridge drops, process restarts and
flaky links without losing user sends or corrupting the encrypted store, while
keeping the Stage 1 trust boundary and the Stage 2 encrypted store intact.

**In scope**

- Exponential backoff with full jitter on sync.
- Encrypted persistent outbound queue.
- Idempotent transaction-ID (`txn_id`) retry handling.
- Hard caps on retry buffers and the media cache.
- Automatic URL previews disabled.
- Read receipts opt-in only.
- Remote avatar fetches disabled by default.

**Out of scope:** UI work (`indigo-ui` remains an empty shell); Store/release
packaging and notarisation (Stage 4); new crypto primitives, key hierarchies or
SAS/Olm/Megolm changes; federation behaviour, room-state caching, push
notifications, background wakeups or server-side sync algorithm changes.

### Decision record

| Decision | Value | Rationale |
| --- | --- | --- |
| `QUEUE_MAX_RECORDS` | 5,000 records | Bounded retry buffer with room for realistic offline bursts |
| `QUEUE_MAX_BYTES` | 16 MiB (16,777,216 B) | Hard disk cap under `/data/indigo-core`; avoids `/data` exhaustion |
| `QUEUE_MAX_AGE` | 7 days (604,800,000 ms) | Stale unsent records must not grow forever; age cap blocks new enqueues with `QueueFull` |
| `OVERFLOW_POLICY` | Reject new sends with typed `QueueFull` (`E_QUEUE_FULL`) | Never silently drop an unsent user message; caller decides retry |
| `RETRY_AFTER` | Honor server `Retry-After` for that attempt, capped at `BACKOFF_MAX` = 15 min, then resume local jitter | Respect server backpressure without unbounded sleeps; next attempt returns to local jitter |
| `BACKOFF_BASE` / multiplier / cap | 1 s base, multiplier 2, full jitter, cap 15 min (900,000 ms) | Bounded exponential backoff with jitter for Radio drops and flaky links |
| `RESET` | Reset backoff only on a successful sync response | Failed/partial attempts must keep escalating; success clears state |

## 2. Threat model delta

**Assets:** outbound message content (including encrypted room-event payloads
before encryption), room/session keys, `txn_id` values, retry metadata (room
IDs, timestamps, attempt counts, next-attempt times, queue sizes), the access
token and the encrypted store passphrase.

**Adversaries and faults:** Radio-bridge/network drop, process kill (including
SIGKILL), wall-clock jump backward or forward, disk full near capacity, hostile
or malformed homeserver responses (oversized bodies, bad `Retry-After`, hostile
4xx/5xx), and replay of queued transactions by an observer or a retrying
client.

**New risks introduced by persistence**

- **Plaintext on disk:** queued content could leak outside the encrypted store; the queue is encrypted at rest using the Stage 2 encrypted-store key path, and no message body or key material is written to plaintext files, logs or metrics.
- **Queue growth:** persistent records and media bytes could exhaust `/data`; hard caps and fail-closed enqueue reject new work rather than dropping existing work.
- **Duplicate sends:** retrying a send could duplicate a room event; every record keeps one stable `txn_id` from enqueue through all retries and restarts.
- **Metadata leakage in logs:** logs emit only allow-listed counters and static codes (Section 9), never message content, room names, user IDs, tokens, or txn IDs.

## 3. Components and ownership

| Component | Crate / module | Responsibility | Trust boundary |
| --- | --- | --- | --- |
| Sync loop | `indigo-net` sync worker + `indigo-core` sync driver | Execute bounded GET `/v3/sync` requests; report typed transport/HTTP outcomes; core decides when the next poll runs | Net holds TLS/HTTP and bounded opaque bytes; core holds cursor, decrypted state and scheduling policy |
| Backoff policy | `indigo-core/src/backoff.rs` (pure module) | Classify failures, compute jittered delay, enforce caps, `Retry-After` precedence and reset rule | Crypto-core; no network access; deterministic with injected jitter seed |
| Outbound queue | `indigo-core/src/outbox.rs` + encrypted store | Persist, order and flush send records; encrypt content at rest; enforce capacity/age caps | Crypto-core only; net sees only bounded serialized HTTP request bodies as in Stage 2 |
| `txn_id` store | `indigo-core/src/outbox.rs` (record field) | Generate once at enqueue, persist and reuse without regeneration; deduplicate local echo | Crypto-core; never generated in net or UI |
| Media cache | `indigo-core/src/media.rs` over `/data/indigo-core/media-cache` | Store encrypted media entries with LRU eviction and caps; request bounded fetches through net | Cache/decryption in core; net performs egress-guarded fetch and returns bounded opaque bytes |
| Privacy defaults | `indigo-core/src/privacy.rs` (persisted encrypted settings) | Default-off previews/receipts/avatars; expose explicit opt-in flags for future UI; deny-by-default gates | Crypto-core; net refuses preview/avatar fetch paths that core did not explicitly authorize |
| Metrics / logging | `indigo-core/src/metrics.rs` + existing Stage 2 static logging | Aggregate queue depth, oldest age, retry count, backoff state and dropped-send count; allow-listed logs | Core owns counters; net may log bounded status codes only; no content, IDs or secrets |

All network I/O remains in `indigo-net` behind the Stage 1 egress guard and
capability-scoped IPC. `indigo-core` keeps zero `Cap::Net`; `indigo-ui` is not
used by Stage 3 logic.

## 4. Sync backoff design

**Triggers**

- Transport failure or IPC/HTTP timeout (`E_CONNECT`, `E_DNS`, `E_TLS`,
  `E_TIMEOUT`, EOF/Radio drop).
- HTTP `5xx` (`500`, `502`, `503`, `504`; any other `5xx` treated as
  retryable).
- HTTP `429` rate limit.
- Timeout waiting for a sync response (bounded by Stage 2's
  `MAX_SYNC_TIMEOUT_MS = 5,000 ms` plus transport deadline).
- HTTP `4xx` other than `429` and `401`/`403` are **not** retried by backoff:
  `400`/`404` surface a terminal sync error; `401`/`403` enter the existing
  `E_AUTH_REQUIRED` re-auth path and pause retries without burning attempts.

**Formula (full jitter)**

```text
capped_ms = min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * MULTIPLIER^attempt)
delay_ms  = uniform_integer(0, capped_ms)     # full jitter, inclusive
```

`attempt` is 0 for the first retry after a failure (so the first cap is the
1 s base). If the server supplies a valid `Retry-After` (delta-seconds or
HTTP-date, converted to milliseconds), the delay for **that attempt** is
`clamp(retry_after_ms, 0, BACKOFF_MAX_MS)`: the server value overrides the
computed jittered delay for that attempt, capped at 15 minutes, and the next
attempt resumes local jittered backoff. A `Retry-After` above `BACKOFF_MAX_MS`
is clamped to 900,000 ms. `SCHEDULER_MIN_TICK_MS = 100` is the minimum wakeup
granularity if a jitter draw is 0.

| Constant | Value | Meaning |
| --- | ---: | --- |
| `BACKOFF_BASE_MS` | 1,000 ms | Base delay before the first retry |
| `BACKOFF_MULTIPLIER` | 2 | Exponential multiplier per consecutive failure |
| `BACKOFF_MAX_MS` | 900,000 ms (15 min) | Hard cap for local backoff and `Retry-After` |
| `MAX_CONSECUTIVE_FAILURES` | 8 | Failures before surfacing `Degraded` |
| `SCHEDULER_MIN_TICK_MS` | 100 ms | Minimum scheduler wakeup granularity |

**Reset rule:** reset `attempt` to 0 and leave `Degraded` only after a
successful sync response (HTTP `200` with a valid parsed sync body). A TCP
connect, TLS handshake, HTTP `401` re-auth attempt, or empty/partial response
does not reset backoff.

**Hard maximum and degraded state:** retries never exceed
`BACKOFF_MAX_MS` (15 minutes). After `MAX_CONSECUTIVE_FAILURES` consecutive failures
the sync state becomes `Degraded` (a status flag exposed to the future UI and
metrics; sync continues at the capped jittered delay until success). There is
no automatic unbounded retry loop.

**Determinism:** production seeds a local `u64` jitter seed once per process
from the existing `getrandom` path and derives per-attempt draws with a
non-cryptographic PRNG (SplitMix64). Tests inject a fixed seed and deterministic
uniform source through the backoff module; no test depends on wall-clock
randomness, and no new crypto primitive is introduced.

## 5. Outbound queue design

**Record schema (logical fields; stored encrypted as one record)**

```text
queue_id          u64          monotonically increasing local record id
room_id           string       Matrix room id; encrypted at rest
event_type        string       e.g. m.room.message
content_enc       bytes        event content encrypted via Stage 2 store cipher
txn_id            string       36-byte lowercase UUIDv4, generated once at enqueue
created_at_ms     u64          wall-clock UTC milliseconds at enqueue
attempt_count     u16          retry attempts consumed (0..=MAX_SEND_ATTEMPTS)
next_attempt_at_ms u64         wall-clock UTC milliseconds; 0 = due now
state             enum         Pending | InFlight | RetryWait | TerminalFailed
failure_reason    enum/null    bounded E_* code once TerminalFailed
```

`content_enc` is the only content representation persisted; plaintext event
content exists transiently in `indigo-core` memory and is zeroized after the
store write and after each encryption/send step.

**Encryption at rest:** reuse the Stage 2 encrypted-store key path
(`SqliteCryptoStore` + `StoreCipher`, unlocked with the existing unlock
passphrase; no second key hierarchy and no new KDF). Queue records live in the
same owner-scoped encrypted area under `/data/indigo-core` (a queue table in
the existing store if schema ownership allows, otherwise
`/data/indigo-core/outbox.sqlite3` opened with the same `StoreCipher`). In
production the unlock passphrase/derived key exists in the zeroizing
`SecretString` owned by `indigo-core` and is wiped on close/exit and rejected
by the Stage 2 guard/lock on wrong passphrase (`E_STORE_UNLOCK`,
`E_STORE_BUSY`). Test builds read `unlock_passphrase` in plaintext from
`/etc/indigo/test-config.json` (throwaway test configuration only).

**Ordering:** strict per-room FIFO by `queue_id`/`created_at_ms`; at most one
`InFlight` record per room. A retrying head-of-line record blocks later sends
in the same room (preserving order) but does not block other rooms. Flush
concurrency is bounded to `MAX_CONCURRENT_ROOM_FLUSHES = 4`; cross-room sends
are independent.

**Capacity caps (hard limits)**

| Cap | Value | Enforcement |
| --- | ---: | --- |
| `QUEUE_MAX_RECORDS` | 5,000 records | Count includes all stored states; hard retry-buffer cap |
| `QUEUE_MAX_BYTES` | 16 MiB (16,777,216 B) | Sum of encoded record sizes/encrypted payloads; hard disk cap |
| `QUEUE_MAX_AGE_MS` | 7 days (604,800,000 ms) | Oldest unsent record past age blocks new enqueues with `QueueFull`; unsent records are retained |
| `MAX_SEND_ATTEMPTS` | 8 | Retryable failures exhausted -> `TerminalFailed("E_RETRY_EXHAUSTED")` |
| `MAX_CONCURRENT_ROOM_FLUSHES` | 4 | In-memory flush workers/requests |

**Overflow policy:** **reject new sends with the typed `QueueFull` error**
(`E_QUEUE_FULL`) whenever the record, byte or age cap would be exceeded. Never
evict or silently drop an unsent user message; existing records and bytes stay
untouched. Justification: an accepted send is a user expectation; silently
discarding an older send is worse than telling the caller to retry later. A
record past `QUEUE_MAX_AGE_MS` remains stored and blocks new enqueues with
`QueueFull` until explicitly acknowledged/cleared; no automatic silent
deletion. The retry buffer is the persistent queue itself plus bounded
in-memory state (`attempt_count`, one in-flight request per room, at most 4
concurrent room flushes); there is no unbounded retry map.

**Restart recovery:** on unlock, the queue opens in a single SQLite
transaction, finds rows in `InFlight` (response may have been lost when the
process died) and moves them back to `Pending` while preserving `txn_id`,
`attempt_count`, content and ordering. `RetryWait` rows remain scheduled at
`next_attempt_at_ms`; `TerminalFailed` rows remain visible. Flushing resumes
from the per-room head using the same `txn_id`.

**Crash safety:** one SQLite transaction per state transition (enqueue,
`Pending -> InFlight`, `InFlight -> RetryWait`, `InFlight -> TerminalFailed`,
successful removal, media metadata update), with `synchronous=FULL` and the
Stage 2 DELETE rollback journal. **WAL is not assumed or enabled:** Stage 2
proved `-shm` WAL fails on VioletOS `/data`; the vendored `matrix-sdk-sqlite`
uses `PRAGMA journal_mode = DELETE`. The Stage 2 single-instance guard
(`/data/indigo-core/guard.lock`) prevents concurrent writers/boots; interrupted
transactions roll back atomically on open, and CP2's SIGKILL/write-back tests
cover the storage contract.

## 6. Idempotency and retry

**Transaction IDs:** generate one UUIDv4 (122 random bits from existing
`getrandom`) at enqueue and persist it in the record. It is never regenerated
on retry, state change, or restart. Room sends use
`PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}`; to-device
sends use `PUT /_matrix/client/v3/sendToDevice/{eventType}/{txnId}` (Stage 2
paths). `txn_id` is never written to logs or metrics.

**Deduplication and local echo:** the homeserver deduplicates retries for the
same access-token session and `txn_id`, returning the same `event_id`. Locally,
the in-memory/UI-facing echo is keyed by `txn_id`: exactly one echo is created
at enqueue, updated once on the send response, and never duplicated by a retry
or restart. If the process dies after the server accepted the event but before
the response was stored, recovery resets the record to `Pending`, replays the
same `txn_id`, and receives the already-accepted `event_id` without a second
room event.

**Retry classification**

- **Retryable:** transport/I/O errors (`E_CONNECT`, `E_DNS`, `E_TIMEOUT`,
  interrupted response/EOF, Radio-bridge drops), HTTP `5xx`, HTTP `429`, and
  transient IPC `E_BUSY`/`E_TIMEOUT`. Retry count increments and the record
  enters `RetryWait` with the Section 4 backoff; `429` honors `Retry-After`
  precedence.
- **Auth-blocked:** HTTP `401` (including `M_UNKNOWN_TOKEN`) or `403` during
  flush pauses all queue flushes with `E_AUTH_REQUIRED`; records keep their
  state and `txn_id`, no attempt is consumed, and flushing resumes after the
  existing Stage 2 login/session-restore path yields a valid session.
- **Terminal:** all other HTTP `4xx` (e.g. `400`, `403` permission,
  `404`, `413`), invalid event schema, or exhausted attempts
  (`MAX_SEND_ATTEMPTS = 8`) transition the record to
  `TerminalFailed` with a bounded reason code. Terminal records are never
  retried automatically; they remain counted in queue caps until explicitly
  acknowledged/cleared by a future UI or operator API.

**Attempt cap interaction:** each retryable failure consumes one attempt and
one backoff step (`attempt_count += 1`, `next_attempt_at_ms = now + delay`).
The backoff delay is capped at `BACKOFF_MAX_MS` (15 minutes), and a server
`Retry-After` for that attempt is honored up to the same cap before local
jitter resumes. After the 8th retryable failure the record becomes
`TerminalFailed`; the queue moves to the next eligible room while preserving
the failed record and its `txn_id`.

**Guarantee:** transport is **at-least-once** (a request may be sent more than
once). User-visible delivery is **effectively exactly-once** for room sends
under Matrix's homeserver `txn_id` deduplication with a stable session/token;
if a token/session is rotated or a homeserver violates deduplication,
duplicate rooms events cannot be ruled out by the client alone. The client
never claims transport-level exactly-once.

## 7. Media cache and privacy defaults

**Media cache:** owned by `indigo-core` under `/data/indigo-core/media-cache`,
encrypted at rest through the same Stage 2 `StoreCipher` key path (no new key
hierarchy). `indigo-net` fetches through its Stage 1 HTTP proxy only after a
bounded core request, caps response size, refuses redirects and returns opaque
bytes; decrypted media never leaves `indigo-core`.

| Cache constant | Value | Policy |
| --- | ---: | --- |
| `MAX_MEDIA_CACHE_BYTES` | 64 MiB (67,108,864 B) | Hard total cap for cached media payloads |
| `MAX_MEDIA_CACHE_ENTRIES` | 256 entries | Hard entry-count cap |
| `MAX_MEDIA_ENTRY_BYTES` | 4 MiB per entry | Larger remote media is rejected with `E_MEDIA_TOO_LARGE` |
| Eviction | LRU by `last_access_at_ms` | Evict least-recently-used entries until both byte and entry caps hold; never evict an entry being read/written; never touch the outbound queue to make room |
| Cache location | `/data/indigo-core/media-cache` | Owner-scoped by VioletOS `path_rule`; encrypted entries and bounded metadata only |

**Privacy defaults (all default OFF, stored in encrypted settings):**

- **Automatic URL previews: DISABLED.** No preview fetch is generated
  automatically. If later enabled by an explicit user action, a fetch requires
  that explicit action for the URL and must pass the Stage 1 egress guard;
  prefetching, link scanning and automatic preview jobs are forbidden.
- **Read receipts: OFF by default.** No read receipt is sent automatically on
  room read/open/sync. An explicit opt-in toggle
  (`privacy.send_read_receipts = false` default) is required; when enabled by
  the user, receipts are sent only for explicitly visible/read events through
  the bounded IPC path. Stage 3 persists the flag and policy gate; UI is later.
- **Remote avatars: NOT FETCHED by default.** The client renders a local
  placeholder only; no remote avatar URL is dialled unless a future explicit
  user opt-in (`privacy.fetch_remote_avatars = false` default) enables it for
  that request.

**Egress guard invariant:** every remote fetch — media, future opt-in previews
and future opt-in avatars — still goes through `indigo-net`'s Stage 1 egress
guard (`egress.rs`): HTTPS-only, DNS answers validated and pinned to the chosen
IP, loopback/private/link-local/CGNAT/multicast/reserved/IPv4-mapped addresses
blocked, redirects refused, TLS 1.3-only, bounded response bodies, and
allow-listed paths in `policy.rs`. A privacy opt-in never bypasses the guard.

## 8. Failure modes

| Failure | Detection | User impact | Recovery | Test |
| --- | --- | --- | --- | --- |
| Radio bridge drop mid-handshake | Net reports `E_CONNECT`/`E_TLS`/EOF; core sees sync transport error | Sync pauses; after 8 failures state `Degraded` | Retry with jittered backoff; reset only on successful sync `200` | Flapping transport scenario in net/QEMU harness |
| Process SIGKILL mid-transaction | Fresh boot: Stage 2 guard sees stale lock; SQLite open recovers rollback journal | Brief "reconnecting/pending" state; no lost or duplicated send | Interrupted transaction rolls back; `InFlight` rows reset to `Pending` with the same `txn_id` | Kill during enqueue/flush; boot twice on same disk and compare records |
| Disk full at 99% | SQLite write returns `SQLITE_FULL`/`E_STORE_IO`; media write fails | Enqueue rejected with `E_QUEUE_FULL`/`E_STORE_IO`; existing queue intact; media fetch rejected or LRU-evicted | Retry after space is freed; never drop queued records or corrupt store | Filled `/data` quota/fault injection test |
| Clock jump backward | `now_ms < recorded_at_ms` or `next_attempt_at_ms` appears in future by more than tolerance | Retry may wait slightly longer; no spin | Clamp negative elapsed to 0 and schedule at `SCHEDULER_MIN_TICK_MS`; wall-clock deadlines re-evaluated, attempt cap still enforced | Injected wall clock moving backward |
| Clock jump forward | `now_ms` jumps past `next_attempt_at_ms`/age | Due work runs once; expired records become `TerminalFailed("E_QUEUE_EXPIRED")` | Retry attempt cap and hard delay cap still bound work; no burst replay beyond the per-room head | Injected forward jump (days) |
| Queue overflow | Enqueue would exceed records/bytes/per-room/entry cap | New send rejected with `E_QUEUE_FULL`; existing queue unchanged | Caller retries after space clears; terminal records cleared explicitly | Fill to each cap and assert rejection, no eviction |
| Duplicate `txn_id` replay | Homeserver returns existing event ID; local echo sees repeated response | No duplicate room event or duplicate echo | Reuse stable `txn_id`; dedupe echo by `txn_id`; keep record until response accepted | Fake homeserver replay test + kill-between-send-and-response test |
| Expired access token during flush | HTTP `401`/`M_UNKNOWN_TOKEN` during send/sync | Queue pauses with `E_AUTH_REQUIRED`; pending sends retained | Existing Stage 2 login/session restore obtains a valid session; resume with same records/txn IDs and no burned attempts | Mock `401` then restore, assert no duplicate/loss |
| Hostile/oversized homeserver response | Stage 2/3 bounds (`E_RESPONSE_TOO_LARGE`, malformed JSON, invalid `Retry-After`) | Sync/send pauses; no content written | Reject response with typed error, apply bounded backoff or terminal classification | Unit tests for bounds, bad JSON, invalid Retry-After |
| Media fetch refused by egress guard | `E_EGRESS_BLOCKED` / `E_PATH_NOT_ALLOWED` from net | Media remains uncached; placeholder/no preview | No retry bypass; optional user-visible generic failure | Egress guard + policy tests with loopback/private URLs |

## 9. Observability

**Metrics (aggregated counters/gauges; no labels with content or identifiers):**

- `sync_queue_depth` — current outbound queue records (by state aggregate
  only; no room/user labels).
- `sync_oldest_record_age_seconds` — oldest non-terminal queue record age.
- `sync_retry_count_total` — retryable failures/retries across sync and sends.
- `sync_backoff_state` — enum `Healthy | Backoff | Degraded` plus numeric
  `attempt`/`next_delay_ms`.
- `dropped_send_count` — number of terminal-failed records explicitly
  discarded after a typed failure; must be 0 for silent drops (there is no
  silent-drop path).
- `media_cache_bytes` / `media_cache_entries` — cache usage against caps.

**Allowed log fields:** static event names, error codes from the bounded
`E_*` set, numeric counts (`queue_depth`, `attempt`, `delay_ms`,
`http_status_class`), TLS version, state enum, zeroization booleans, and
bounded timings. **Forbidden:** message bodies, event JSON, room IDs/names,
user IDs, `txn_id`, media URLs/bytes, tokens/passwords/passphrase, Olm/Megolm
keys, SAS/emoji values, raw HTTP headers or bodies. This extends the Stage 2
§5 logging allow-list and redaction rules; no tracing subscriber is installed
and error messages never echo request/response bodies or identifiers.

## 10. Test plan and Stage 3 gate

**Unit tests (host, deterministic):**

- Backoff math with injected jitter seed: base/multiplier/cap progression,
  full-jitter bounds, hard cap, `Retry-After` precedence and clamp, reset only
  on successful sync response, degraded transition at 8 failures.
- Retry classification for transport errors, `5xx`, `429`, `401`/`403`
  auth-blocked, other `4xx` terminal, and invalid responses.
- `txn_id` stability across retries, restart simulation and duplicate response.
- Queue record schema/encryption: plaintext content never appears in the
  encrypted store file (canary scan), wrong-passphrase open fails closed.
- Queue overflow: reject new at record/byte/per-room caps with `E_QUEUE_FULL`;
  no existing record is evicted or silently dropped.
- Media cache: byte/entry caps, single-entry limit, LRU eviction, concurrent
  access exclusion, encrypted-at-rest canary scan.
- Privacy defaults: previews, read receipts and remote avatars are off with no
  fetch path; opt-in gates are explicit.

**Integration tests (host + AArch64 QEMU):**

- Kill (`SIGKILL`) and restart mid-enqueue and mid-flush on the same
  persistent disk; queue survives with no loss and no duplicate delivery.
- Duplicate `txn_id` replay: server returns same event ID; local echo stays
  single.
- Disk-full injection at 99%: store/queue fail closed; media evicts or rejects;
  existing records intact.
- Clock skew tests: backward and multi-day forward jumps; caps/age expiry hold.
- Flapping transport: drop mid-handshake and mid-response; backoff/jitter and
  `Degraded` surface; successful sync resets state.
- Egress-guard tests for media/preview/avatar URLs (loopback/private blocked).
- Full workspace tests green on Linux arm64 and macOS (Stage 2 baseline suites
  remain green; no crypto test regressions).

**Stage 3 gate checklist (each item pass/fail):**

- [ ] Backoff includes jitter and a hard cap, proven by test
- [ ] Queue survives restart with no loss and no duplicate delivery
- [ ] txn IDs are stable across retries
- [ ] Queue and media cache enforce hard caps
- [ ] URL previews, read receipts and remote avatars are off by default
- [ ] No plaintext message body or key material in logs or on disk
- [ ] Full workspace tests green on Linux arm64 and macOS

## 11. Open questions

1. **Media cache caps:** confirm `64 MiB / 256 entries / 4 MiB per entry` and
   LRU eviction priority vs. queue storage. **Owner:** needs decision.
2. **Wall-clock persistence:** confirm persisted retry deadlines use wall-clock
   UTC with monotonic in-process scheduling and the clock-jump clamps above.
   **Owner:** needs decision.
3. **Terminal-failed retention:** confirm `TerminalFailed` records remain until
   an explicit clear/acknowledge API (never auto-deleted) and how that API is
   exposed before UI exists. **Owner:** needs decision.
4. **Privacy toggle storage/surface:** confirm the three default-off flags live
   in encrypted settings and are only reachable through explicit future UI
   actions (no CLI/config bypass in release builds). **Owner:** needs decision.

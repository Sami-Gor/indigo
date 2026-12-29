# THREAT_MODEL.md — Indigo native Matrix client on VioletOS

Phase 1 threat model and security gate (Stage 0 baseline; Stage 1 QEMU-only isolation proof; Stage 2 complete through CP4 at `main` `8088c7fa736e2cffb98214be139acda637cef84f`, QEMU-only).

- **Platform pin (Stage 1 combined):** VioletOS
  `Immortal-Protocols/VioletOS` commit
  **`262b9f2ac2a462dc34b758f72cc566b5e422dd0c`** (branch
  `indigo-phase1-combined`), the merge of `entropy-trusted-source`
  (`b9a728a472cd60869979e947c5f87603a555c179`) and
  `ipc-capability-scoped` (`f5e210f1b5e9d8bba0011693a86d58f04e306958`)
  from `d9f0570444750935f523c82b4be00dde09140e4e`. The merge conflict in
  the host integration stand-in (`tests/integration/open/front.rs`) was
  resolved by keeping both the trusted-entropy read path and the IPC
  descriptor path. Combined `make test-unit`, focused entropy/IPC
  integration runs, and `make qemu-image && make test-system` all pass.
  A local test-only Home-visibility patch for the Indigo apps is recorded
  in `patches/violetos-test-stage1.patch` and is not part of the pin.
- **Indigo status:** Stage 1 **QEMU-only** isolated boundaries are
  implemented (`indigo-core` with zero `Cap::Net`, zeroized secret
  buffers and bounded framing; `indigo-net` with `Cap::Net`, rustls TLS
  1.3, egress guard and bounded queues), connected over the
  capability-scoped IPC channel with mutual boot-image `ipc:` grants.
  **Stage 2 is complete through CP4** (landed on `main` at `8088c7fa736e2cffb98214be139acda637cef84f`):
  encrypted `SqliteCryptoStore` + `StoreCipher` session record,
  password/token login and session restore through `indigo-net` against a
  local throwaway test homeserver, minimal classic `GET /v3/sync` parse and
  `next_batch` persistence, `/keys/query` cross-signing status,
  SAS simulation (see #13) using vodozemac ephemeral X25519 + HKDF-SHA256,
  explicit-only confirmation; mismatch/timeout -> Unverified, and a QEMU
  two-boot round-trip proving trust and `next_batch` survive reboot. A
  minimal `indigo-ui` framebuffer view exists (Gate 3C emulator evidence uses
  deterministic fixtures) and the Stage 3 host-side modules (backoff,
  encrypted outbound queue, idempotency/privacy) plus the live protocol v3 UI
  IPC path (core `ViewModel` publisher + typed command handler; UI client,
  state update and command emitter with bounded caps/queues and fail-closed
  validation) are implemented. The live UI IPC path is now **exercised as two
  separate processes** (`/apps/indigo-core` and `/apps/indigo-ui`, distinct
  PIDs) in the AArch64 QEMU emulator journey `cargo xtask live-ipc-e2e`
  (L1..L5, run in `.github/workflows/stage3-e2e.yml`): initial ViewModel
  delivery/rendering, typed `SendMessage` + ACK, fail-closed rejection of an
  oversized frame and clean exits with no content/identifier leakage. Suites:
  indigo-core 166, indigo-net 57, indigo-ui 52, indigo-view-model 7, xtask
  44, indigo-framing 8 (334 tests, 0 failed; the live proof probe adds a
  feature-gated UI test);
  CP4 guest-log and `/data` plaintext scans report 0 hits. Live UI IPC remains
  **emulator-only and unverified on hardware**; all handset gates remain OPEN.
  The optional post-merge host smoke was skipped after the throwaway test
  homeserver was purged (host live verification passed during CP4
  implementation).
- **Handset gate — still OPEN:** the Fogona (Moto G Play 2024) real
  firmware image build remains blocked by the missing shared factory
  firmware cache, and the Fogona boot-seed handoff readiness across two
  cold boots plus absent/rejected-seed fail-closed checks remain
  unverified on hardware. Moto G Pure / Moto G Play 2024 handset gates
  are not cleared by the QEMU `virtio-rng` pass.

## 1. Assets protected

| Asset | Why it matters | Current status (Stage 2 CP4) |
| --- | --- | --- |
| Olm/Megolm identity and session keys, cross-signing keys | Long-term E2EE compromise decrypts history and impersonates the user | Implemented in `indigo-core` (`OlmMachine`, zero `Cap::Net`), encrypted at rest in `SqliteCryptoStore`; QEMU CP1–CP4 |
| Decrypted message plaintext, room state, verification state | Confidentiality/integrity of conversations | Handled only inside `indigo-core`; explicit-only SAS/trust state machine; live UI receives only bounded sanitized `ViewModel` snapshots (static system lines/counts, no keys/tokens/IDs/bodies) over the protocol v3 UI IPC channel; host-tested and exercised as two separate processes in the AArch64 QEMU emulator (L1..L5); hardware unverified; QEMU CP4 |
| Local SQLite database and key store | Contains keys, tokens, room data; at-rest theft or tampering | Encrypted `SqliteCryptoStore` + `StoreCipher` session record at `/data/indigo-core` (DELETE journal); wrong passphrase/tamper/missing state fail closed; SIGKILL crash proof CP2; QEMU CP3/CP4 |
| Access tokens / session credentials | Account takeover | Canonical token in `indigo-core` (encrypted session record); transiently in `indigo-net` as TLS terminator in zeroizing buffers wiped on drop/error/stop (heap-hygiene hardening; swap/dumps/allocator copies not covered), never persisted or logged; QEMU CP3/CP4 |
| Egress / SSRF boundary | Prevent reaching `127.0.0.0/8`, RFC1918, link-local/metadata (`169.254.169.254`), loopback services, DNS rebinding and redirects | Stage 1 QEMU proof: egress guard blocks loopback/private/link-local/CGNAT/multicast/reserved and validates all DNS answers before connect; redirects refused |
| UI integrity and sanitized rendering | Hostile room payloads (HTML/Markdown, bidi overrides, oversized JSON, images) must not execute code or mislead | Live UI IPC path implemented: core publishes only sanitized bounded `ViewModel` snapshots and accepts typed `SendMessage`/`VerifyDevice`/`Redact` commands; the live `indigo-ui` manifest has `caps:` empty and only `ipc: connect indigo-core` (fixture manifest has no IPC grant), no net/data/key access; malformed/oversized/replayed/unknown messages fail closed; host unit/integration tests and the two-process QEMU emulator journey L1..L5 (oversized frame rejected fail-closed); hardware unverified |

## 2. Adversaries and scope

### In scope

- **Malicious or hostile remote content:** federated/room events, malformed
  JSON, deep nesting, oversized payloads, malicious media, hostile
  homeserver responses, redirects and DNS rebinding.
- **Network attacker:** passive/active observer on Wi-Fi/cellular, DNS
  spoofing, forged HTTP/HTTPS endpoints, MIDM on unauthenticated paths
  (e.g. SNTP is unauthenticated in VioletOS; TLS for Matrix is not).
- **Co-resident hostile apps on the same phone:** another installed app
  attempting to read keys/data, impersonate the client, reach loopback
  services, or exhaust memory/slots/sockets.
- **Local storage attacker:** offline access to the `/data` volume or
  rollback of stored state (within VioletOS's existing at-rest encryption
  limits; see §5).
- **Supply chain / build integrity:** compromised crates, unpinned
  toolchains, non-reproducible binaries, release artifact tampering.

### Out of scope (explicitly)

- **seL4 kernel compromise** or hardware/firmware compromise (Baseband,
  boot ROM, secure monitor, debug interfaces). The kernel, supervisor,
  Display's trusted UI, and the boot chain are trusted.
- **A compromised Open Runtime or process manager as the primary
  adversary.** VioletOS's own Open Runtime README states that app isolation
  from a compromised Open Runtime is not yet implemented; this is a known
  platform TCB limitation recorded in §5, not something Indigo can fix in
  application code.
- **Federated metadata privacy** (who talks to whom, room membership,
  timing, IP addresses visible to homeserver/federation) and traffic
  analysis.
- **Physical coercion / malicious user with unlocked phone / passcode
  disclosure**, and hardware side channels.
- **Homeserver operator compromise** (a homeserver sees metadata and
  ciphertext envelopes by design; E2EE protects content only).
- **Automatic updates of the operating system** beyond relying on
  VioletOS's verified-boot/package mechanisms.

## 3. Trust-boundary architecture (implemented; live UI IPC emulator-exercised; handset/hardware pending)

Indigo splits three natures:

1. **`indigo-core` (crypto-core)** — wraps `matrix-sdk-crypto`
   (`OlmMachine`), holds identity/Megolm keys and device verification state,
   and has **zero network access**.
2. **`indigo-net` (net-worker)** — owns TLS/HTTP, homeserver transport and
   bounded sync request/response bytes (CP4 uses classic `GET /v3/sync` with
   a bounded query; simplified Sliding Sync design/validation is documented
   in `STAGE2_DESIGN.md` and `docs/test-homeserver-validation.md`). It must
   never see decrypted message plaintext or long-term keys. It enforces an
   egress guard (public IPs only by default; block private/loopback/link-local,
   re-check after DNS and on every redirect).
3. **`indigo-ui` (ui-shell)** — minimal framebuffer receiver of sanitized
   already-decrypted view models only, emitting typed commands (`SendMessage`,
   `VerifyDevice`, `Redact`), and performing no network, `/data` or key/token
   operations. It connects over a second VioletOS capability-scoped IPC
   channel (mutual grants in `stage3-live-apps/indigo-ui/manifest.txt`
   and `stage3-live-apps/indigo-core/manifest.txt`: `ipc: connect indigo-core`
   ↔ `ipc: accept indigo-ui`; `indigo-ui` `caps:` empty; existing Stage 1/CP/
   Stage 3 E2E and 3C fixture images keep their prior manifests) using the
   unchanged protocol v3 framing with a bounded 10-byte UI envelope inside the
   existing `MSG_SYNC_BATCH` message: `ViewModel` updates UI←core, typed
   `Command` messages UI→core, and correlated `CommandAck`/`MSG_ERROR`
   replies. Core publisher queue 4, core command queue 8, UI outbound queue
   16; ViewModel ≤ 64 KiB, command ≤ 16 KiB; malformed, oversized, replayed,
   unknown or wrong-direction messages fail closed. The live-IPC QEMU image
   packages those staged manifests with `indigo-core-live` and
   `indigo-ui-live` as separate apps. The path is **implemented, host-tested,
   and exercised as two separate processes in the AArch64 QEMU emulator**
   (`cargo xtask live-ipc-e2e`, L1..L5); hardware validation remains open and
   no hardware validation is claimed.

Other planned controls:

- Bounded channels/queues between boundaries to prevent memory-exhaustion
  DoS; explicit byte/entry caps on events/media/retry buffers.
- `zeroize` secrets in memory where the code owns copies: zeroizing buffers
  and explicit wipes cover tokens, passwords, plaintext, request/response
  serialization buffers and IPC frames on normal, error, parser-reset and stop
  paths; redaction of tokens/keys/plaintext from all logs; never log message
  bodies. This is heap-hygiene hardening, not an absolute guarantee: it does
  not cover swap, core dumps, allocator copies, kernel/IPC transport copies,
  the peer process, or intermediate allocations/serde temporaries during
  buffer growth or parsing. Verification is QEMU AArch64 only; handset gates
  remain open.
- TLS 1.3-only via `rustls` with `ring` (no OpenSSL C ABI), bundled/pinned
  roots (`webpki-roots`), certificate and hostname validation, bounded
  DNS/connect/handshake/HTTP deadlines.
- Live UI IPC controls (host-tested and two-process QEMU emulator-exercised):
  `indigo-core/src/ui_ipc.rs` validates
  the runtime-injected `violet-ipc 1 indigo-ui` peer identity line before
  serving frames, publishes only snapshots from the read-only
  `crate::view::view_model` accessor, bounds/validates every ViewModel and
  command, wipes queued command strings and `Zeroizing` payload/envelope/frame
  buffers, and never logs message bodies, identifiers or secrets. No protocol
  v3 wire-format or validation change (`indigo-core/src/protocol.rs` and
  `indigo-net/src/protocol.rs` remain byte-identical). `indigo-ui` keeps no
  network capability, no `/data` access and no key/token path (manifest and
  dependency/source capability test).
- No automatic URL previews, remote avatar fetches, or read receipts by
  default (later stages).
- Reproducible release build: pinned `rust-toolchain.toml`, committed
  `Cargo.lock`, `--locked`, path remapping, `SOURCE_DATE_EPOCH`, published
  SHA-256, and release-gate ELF checks (W^X, PIE, sealed RELRO).

## 4. Stage 0 controls actually implemented and verified (historical baseline)

Historical Stage 0 snapshot (Rust 1.91.1 / VioletOS `d9f05704`); the current
toolchain pin is Rust 1.98.1 and the current VioletOS pin is `262b9f2a`
(see `README.md` and `STAGE2_DESIGN.md`).

| Control | Evidence |
| --- | --- |
| Three crate shells with `#![forbid(unsafe_code)]`; release profile `panic=abort`, `lto=fat`, `opt-level=z`, `strip=true`, `codegen-units=1`, `overflow-checks=true` | `Cargo.toml`, `indigo-core/src/lib.rs`, `indigo-net/src/lib.rs`, `indigo-ui/src/lib.rs` |
| Exact stable Rust toolchain pinned | `rust-toolchain.toml` (`1.91.1`), `rustc 1.91.1 (ed61e7d7e 2025-11-07)`; `Cargo.lock` committed |
| Static AArch64 musl PIE passing VioletOS release gate (`elf_check.py`: PIE, no W^X segment, sealed RELRO, relative relocations only) | `scripts/build-probe-aarch64.sh`; ELF size/hash in `STAGE0_REPORT.md` |
| Certificate-validated TLS 1.3 with bundled roots, TLS 1.2 disabled in the probe config | `indigo-net/src/bin/indigo-probe.rs` (`webpki_roots`, `with_protocol_versions(&[TLS13])`) |
| Bounded deadlines and explicit non-zero failure codes | Probe constants: DNS 5 s, connect 10 s, TLS 15 s, HTTP 20 s; exit codes 10–43 |
| Guest smoke tests of `getrandom`, `/dev/urandom`, DNS, TCP, TLS 1.3, HTTP 200 | `probe-guest.log`; probe exited 0; `make test-system` baseline passed |
| Entropy provenance treated separately from smoke tests | `SYSCALLS.md` §3; boot log only shows timer-jitter seeding |

## 4a. Stage 1 controls actually implemented and verified (QEMU only)

| Control | Evidence |
| --- | --- |
| Split into boot-image apps with mutual `ipc:` grants (`indigo-core`: `ipc: connect indigo-net`, no `caps: net`; `indigo-net`: `caps: net`, `ipc: accept indigo-core`; 3C `indigo-ui` fixture manifest: `caps:` empty, no IPC) | `stage1-apps/*/manifest.txt`, `stage3-apps/indigo-ui/manifest.txt`; image `/apps/.manifests` |
| Live separate-app UI manifest pair (`indigo-core`: `ipc: connect indigo-net` + `ipc: accept indigo-ui`; `indigo-ui`: `caps:` empty + `ipc: connect indigo-core`) packaged into the live-IPC QEMU image; existing Stage 1/CP/Stage 3 E2E/3C fixture manifests unchanged | `stage3-live-apps/*/manifest.txt`; host manifest test; `cargo xtask package stage3-live-ipc`; `cargo xtask live-ipc-e2e` L1..L5 (`started /apps/indigo-core as pid`, `started /apps/indigo-ui as pid`, distinct PIDs; emulator only) |
| `indigo-core` cannot open network sockets: AF_INET TCP and UDP both fail with `EACCES` (errno 13); `indigo-net` is the only app holding `Cap::Net` | QEMU guest log: `indigo-core: network_denied=true tcp_errno=13 udp_errno=13 expected=EACCES`; `[open] policy: indigo-core (pid 116) may not use net` |
| `indigo-core` <-> `indigo-net` channel over `/dev/violet/ipc/listen/indigo-net` and `/dev/violet/ipc/connect/indigo-net`; runtime injects peer identity | `indigo-net: peer=indigo-core identity=ok`; `indigo-core: ipc_connected=true ... peer=indigo-net cap_net=false` |
| Bounded request/response framing (max request 1 KiB, max response body 64 KiB), reject oversize before allocation | `framing/src/lib.rs` (published as `indigo-framing` 0.1.0-alpha.4; re-exported by `indigo-net/src/framing.rs`); guest `framing_bounds max_request=1024 max_response_body=65536`; host unit tests |
| Zeroization on secret buffers (`zeroize` crate, explicit wipe and Drop) | `indigo-core/src/secret.rs`; guest `indigo-core: ipc_response ... has_versions=true zeroized=true`; host unit test |
| Egress guard blocks loopback/private/link-local/CGNAT/multicast/reserved/IPv4-mapped addresses; validates every DNS A record and pins the chosen IP (DNS rebinding defence); refuses redirects | `indigo-net/src/egress.rs`, `indigo-net/src/bin/indigo-net.rs`; guest logs `egress_guard_selftest blocked=14 ...`, `egress_blocked target=127.0.0.1 ... reason=loopback`, `...10.0.0.1... reason=private`, `...169.254.169.254... reason=link-local`, `...localhost resolved=127.0.0.1 reason=loopback connect_attempted=false`; host unit tests |
| rustls TLS 1.3 (bundled roots, certificate/hostname validation) proxy of `GET /_matrix/client/versions` returning HTTP 200 to `indigo-core` | Guest: `indigo-net: proxy status=200 path=/_matrix/client/versions host=matrix.org body_bytes=1627 tls=TLSv1.3 peer=198.18.0.5:443 egress_check=passed`; `indigo-core: ipc_response status=200 ... has_versions=true zeroized=true` |
| Both binaries static-PIE AArch64 and release-gate clean | `indigo-core` 365,544 bytes SHA-256 `61f7d217...`; `indigo-net` 1,059,104 bytes SHA-256 `7871ab50...`; `elf_check.py` with `arch=aarch64` reports `problems: []`, PIE true, `release gate fixed: []` |
| `#![forbid(unsafe_code)]` in both crates and both binaries | `indigo-core/src/lib.rs`, `indigo-core/src/bin/indigo-core.rs`, `indigo-net/src/lib.rs`, `indigo-net/src/bin/indigo-net.rs` |

## 4b. Stage 2 controls implemented and verified through CP4 (QEMU only)

- **Store encryption and crash recovery:** `SqliteCryptoStore` +
  `StoreCipher` session record at `/data/indigo-core`; wrong passphrase,
  tampered, missing and rolled-back state fail closed with `E_STORE_UNLOCK` /
  `E_STORE_CORRUPT` / `E_STORE_MISSING`; a fresh root initializes
  `session-epoch` to `0` explicitly and a missing epoch with existing
  session/key material fails closed with
  `E_STORE_CORRUPT("session_epoch_missing")`; DELETE journal because WAL
  `-shm` fails on VioletOS `/data`; CP2 two-boot SIGKILL crash/reboot proof.
  Whole-volume rollback of `/data` remains outside this in-app check.
- **Login and session restore:** password/token login through `indigo-net`
  against the local throwaway test homeserver over TLS 1.3 (never
  `matrix.org`); encrypted session restore and wrong-passphrase fail-closed
  in QEMU (CP3 is a pre-rewrite commit, no longer available; test CA only via `VIOLET_SSL_CERTS` +
  `test-homeserver` feature).
- **Sync and trust:** minimal classic `GET /v3/sync` parse (bounded, body
  wiped) with `next_batch` persisted in the encrypted crypto store,
  `OlmMachine::receive_sync_changes` for to-device/device-list changes,
  `/keys/query` cross-signing status; SAS simulation (see #13) using
  vodozemac ephemeral X25519 + HKDF-SHA256; explicit-only confirmation,
  mismatch/timeout abort to Unverified; QEMU two-boot round-trip proves
  trust + `next_batch` survive reboot (CP4 pre-rewrite commits, no longer available; merged on
  `main` at `8088c7fa736e2cffb98214be139acda637cef84f`).
- **Known verification limits:** SAS is a local simulation pending #13, and
  the saved verification flag (#45) is not yet tied to a real peer.
- **Secrecy evidence:** CP4 saved guest-log scans (boot1 + boot2) and `/data`
  plaintext scans report 0 hits; CL-strict response parser test
  (`declared_content_length_truncated_by_early_eof_is_an_error`) is green.
- **Public network:** the QEMU CP3/CP4 runs dial only the local test
  homeserver via the relay mapping; guest-log scan reports 0 `matrix.org`
  hits.

## 4c. Stage 3 host-side modules and live UI IPC (host tests + two-process emulator journey; hardware/handset pending)

- **Stage 3 host modules:** jittered sync backoff, encrypted capped outbound
  queue, stable `txn_id` retry classification and privacy defaults in
  `indigo-core`; host tests only (device execution unverified).
- **Live UI IPC:** core-side `ViewModel` publisher and typed command handler
  (`indigo-core/src/ui_ipc.rs`), shared typed commands/bounded envelope and
  ViewModel bounds (`indigo-view-model`), and UI-side client/state update/
  command emitter (`indigo-ui/src/ipc.rs`). Host tests cover round-trip
  ViewModel/command encode/decode over protocol v3, malformed/oversized/
  unknown/replayed rejection (fail closed), bounded-queue backpressure, the
  `indigo-ui` no-net/no-`/data`/no-key capability boundary, and proof that a
  core ViewModel contains no identities, keys, tokens or message bodies.
- **Two-process QEMU emulator journey (`cargo xtask live-ipc-e2e`, L1..L5):**
  the live-IPC image packages `stage3-live-apps/` manifests; serial-log markers
  prove `indigo-core` starts and listens, accepts the `indigo-ui` peer
  identity, publishes its initial sanitized ViewModel, and receives one typed
  `SendMessage` + ACK; a distinct `indigo-ui` PID connects, receives and
  renders/presents the frame, emits the command and receives the ACK, then
  sends an oversized UI frame (`payload_len=16385 max=16384`). Core logs
  `malformed_frame_rejected fail_closed=true oversized=true ... server_closed=true
  handler_pending=0 state_unchanged=true`; the UI observes `code=2`
  (`E_FRAME_TOO_LARGE`); both processes exit 0 and the guest-log scan reports
  no command body, identifier or secret leakage. Emulator only; no hardware
  validation.
- **Caveat:** the `indigo-ui` framebuffer app's Gate 3C emulator evidence
  still runs deterministic fixture view models; the live `indigo-ui-live`
  proof binary is a feature-gated test-only target and existing stage images
  keep their manifests. All handset/hardware validation (full 3C touch/
  display/frame budget, Gate 3D, Fogona/Moto G Pure) remain unrun/unverified;
  emulator-only and handset gates remain OPEN.

## 4d. Accepted risks

| ID | What it is | Why accepted | What would change the decision |
|---|---|---|---|
| #39 | Internal worktree names such as `$HOME/indigo-agent-*` appear in docs and scripts. | They are shell-variable worktree names, not absolute host paths or secrets; the hygiene scan passes. | If they become absolute paths, embed user/host identifiers, or a publishing policy prohibits them. |
| #40 | Release tag `v0.1.0-alpha.3` is annotated but unsigned. | There is no release-signing policy or signing-key workflow yet; pre-1.0 alpha tags rely on GitHub repository controls and release notes. | Before a production/stable release, or when a maintainer signing key and verification workflow exist: require signed tags and document verification. |
| #41 | Older pre-rewrite commits/refs remain fetchable by SHA. | Current tree and history scans are clean (51 commits, no leaks); the old refs were reviewed earlier and contained no secrets. GitHub Support ticket #5207035 covers stale refs. | If a rescan finds secret material, or if the stale refs are restored/changed. |
| #63 | Host-side session/key files inherit default umask modes (typically 0644/0755) rather than chmod 0600/0700 (`indigo-core/src/store.rs:58-60`). | VioletOS `/data` is owner-scoped by the file bridge and has no POSIX mode bits, so modes are enforced by the OS boundary rather than chmod; contents are encrypted at rest. | If session/key files become reachable beyond the app boundary, if host development/test threat assumptions change, or if VioletOS `/data` gains POSIX modes. |
| #67 | Minimal sync filter ignores `timeline.limited` and `prev_batch` (`indigo-core/src/sync.rs:1-6`). | The parser is intentionally a minimal E2EE-only sync parser with a bounded timeline (`MAX_TIMELINE_EVENTS = 8`); full timeline/backfill handling is outside this path. | If timeline-gap/pagination semantics become required for correctness or a later sync/backfill feature. |

## 5. Stage 0 security findings and blockers (historical)

Both Stage 0 blockers below were resolved by the combined VioletOS pin
`262b9f2a` at Stage 1 (see §4a); the text is retained as the record of why
the prerequisites were required.

### Blocker A — entropy provenance is not a secure root

- Source: the Open Runtime HMAC_DRBG is seeded **only from timer jitter**
  (`runtime/open/entropy.rs`, `runtime/open/sys.rs:674-695`). No hardware
  RNG reaches the Open Runtime at boot (`runtime/open/README.md:72`); QEMU’s
  virtio-rng device is not wired into the guest runtime.
- Guest log: `[open] entropy: seeded from timer jitter (256 bits credited to
  4736 samples)`.
- The Stage 0 probe’s two distinct `getrandom` draws prove the API is
  present and non-repeating for that run; they do **not** prove the seed is
  unpredictable to an attacker or survives a quiet device.
- **Decision:** mark blocked on entropy provenance. Do not proceed to
  Stage 1 cryptography until a hardware/secure source is wired and
  validated, or the product explicitly accepts the risk (not acceptable for
  E2EE keys).

### Blocker B — enforceable isolation between crypto-core and net-worker is unavailable

- **Same-process/per-worker split cannot work on VioletOS.**
  `Cap::Net` is checked per app slot/owner (`runtime/open/syscall.rs:1293-1300`,
  `runtime/open/manifest.rs:87-137`), not per thread/worker. All threads and
  forked children share the app’s policy. `seccomp` and `landlock_*` are
  no-ops (`syscall.rs:1252-1272`), so a worker cannot drop its own network
  access. The guest probe observed `worker_net_allowed=true` from a worker
  thread in a `caps: net` app (`stage=isolation`).
- **Separate-app IPC cannot preserve zero network capability.**
  `socketpair(AF_UNIX)`/`SCM_RIGHTS` is limited to one app/process tree
  (no `AF_UNIX` pathname sockets). Cross-app loopback TCP/UDP requires the
  receiver manifest’s `serve: apps` (`runtime/open/sockets.rs`,
  `runtime/open/loopback.rs`), but creating the required `AF_INET` socket
  itself requires `Cap::Net` on both sides, and `serve: apps` is manifest
  authority without user consent and shares one loopback port namespace.
  `memfd_create`/FD passing is per app/process tree; there is no cross-app
  shared-memory/FD channel. A zero-network crypto-core app therefore has no
  sanctioned IPC channel to a net-worker app.
- **Compromised Open Runtime reaches all apps.** VioletOS’s own README
  states isolation of apps from a compromised Open Runtime is not done; the
  runtime parses all syscalls, can request copies of app memory through the
  process manager, and controls program loading.
- **Decision:** mark blocked on enforceable isolation. The proposed
  `crypto-core`/`net-worker` split cannot be enforced as designed on this
  VioletOS pin. Do not proceed to Stage 1 until either VioletOS provides
  per-worker/thread capability enforcement or a separable IPC primitive that
  does not require `Cap::Net` (or a formally accepted platform redesign).

### Other Stage 0 risks / limitations recorded

- **TLS/packet constraints:** only one TLS 1.3 connection was exercised. The
  QEMU network relay resolves names on macOS and dials asynchronously;
  VioletOS networking is IPv4-only (IPv4-mapped/loopback pseudo-IPv6 only).
  MTU/fragmentation, concurrent `/sync` long-poll + `/send`, and
  handshake latency SLOs are unmeasured.
- **Clock:** `CLOCK_REALTIME` starts at image build time and can be moved by
  unauthenticated SNTP (2-of-3 within bounds). A booted device offline can
  have a stale clock, causing TLS certificate validity failures; handle
  cleanly and surface explicit errors. The guest log showed
  `time: synced=1 rounds 1/1 refused 0`.
- **File/locking syscalls for future SQLite:** `flock` is a no-op,
  `fcntl` locks always succeed, and ordinary file `MAP_SHARED` mappings are
  not written back. SQLite must be configured/compiled and tested with this
  in mind; crash/rollback behavior is unverified.
- **`timerfd_*`, `pselect6`, `signalfd`, `inotify`, `clone3` are ENOSYS.**
  Any Tokio/reactor use relying on them needs a guest test; `epoll` timeout
  is available.
- **VioletOS Store trust model:** Store downloads `.vbdl` bundles or ELF
  binaries from GitHub Releases via HTTPS (`apps/open/store/src/github.rs`),
  validates VBDL1 headers, ELF architecture/W^X/PIE constraints, size caps
  (512 MiB) and SHA-256 of the streamed payload, then hands the hash to
  APPSTORE install commands. It is not a publisher-signature scheme in the
  inspected code path; release artifacts must publish SHA-256 and rely on
  HTTPS/GitHub plus repository controls. This is a supply-chain risk to
  document for Stage 4.
- **Loopback/IPC surface:** `serve: apps`/`serve: lan` are manifest-only (no
  consent prompt); loopback ports are one namespace; UDP wildcard behavior
  and coexisting apps can keep each other awake (`runtime/open/README.md`
  “Not done yet”). A later client must not expose localhost services it
  does not need and must validate all local IPC.
- **Log privacy:** the Open Runtime log is a 4 KiB ring; Indigo must never
  print tokens, keys, plaintext, or decrypted view models. Current probe
  logs only an 8-byte RNG prefix (non-secret) and protocol status.

## 6. Security gates by stage

- **Stage 1 gate — met on QEMU (combined VioletOS `262b9f2a`):**
  enforceable crypto-core/net-worker separation, egress guard blocking
  private/loopback/link-local and DNS rebinding/redirects, bounded channels,
  zeroized secrets, and validated seed provenance.
- **Stage 2 gate — met on QEMU (complete through CP4, `main` `8088c7fa736e2cffb98214be139acda637cef84f`):**
  login/session restore, encrypted SQLite/key store, explicit-only
  SAS/cross-signing trust and unverified warnings, redaction in logs,
  crash/rollback tests; suites indigo-core 69 / indigo-net 33.
- **Stage 3 gate — partially implemented (host-side + emulator-exercised; not closed):**
  jittered backoff, encrypted capped outbound offline queue, idempotent
  `txn_id` retry classification, conservative privacy defaults, and the live
  UI IPC publisher/command handler/client path exercised as two separate
  processes in the AArch64 QEMU emulator journey (L1..L5). Radio-flap/device
  runs, full 3C handset touch/display/frame-budget, media-cache caps on
  device, Gate 3D and handset verification remain open/unverified; no
  hardware validation is claimed.
- **Stage 4 gate — not started:** sanitized Markdown/HTML,
  bidi/oversize/image bombs, Store end-to-end verification, reproducible
  release + SHA-256, `cargo audit`/clippy/integration tests, handset
  verification.

**Residual Open Runtime TCB limit (still open):** the Open Runtime remains
the enforcement point for cap-scoped IPC and supplies the Sentinel with the
origin, manifest, owner and path inputs; a compromised Open Runtime can
skip or lie about a policy question and can reach app memory through the
process manager. The separate hardening step of supervisor-minted
pair-specific seL4 endpoint capabilities is not adopted here. The Stage 1
split therefore closes the **app-level** boundary (network-denied
`indigo-core`, egress-guarded `indigo-net`, no FD/SCM_RIGHTS smuggling, bounded framing) but does not claim protection
against a compromised Open Runtime.

**Handset / Fogona gate (still open):** QEMU virtio-rng readiness and the
QEMU Stage 1 isolation proof do not clear the handset gate. The Fogona
boot-seed handoff still needs real firmware/hardware verification
(readiness before Storage/app launch across two cold boots, bounded
fail-closed behaviour with the seed absent/rejected) and a flashable
Fogona image built from the shared factory firmware cache. The Moto G Pure
and Moto G Play 2024 handset gates remain unverified.

**Current verdict:** Stage 0 guest functionality, the Stage 1 QEMU-only
isolation proof (combined VioletOS `262b9f2a`), and **Stage 2 complete
through CP4** (landed on `main` at `8088c7fa736e2cffb98214be139acda637cef84f`) pass on QEMU. Entropy
provenance is resolved on QEMU via the privileged `virtio-rng` producer and
capability-scoped IPC resolves the app-level isolation primitive on QEMU;
the residual Open Runtime TCB limit and the Fogona handset gate remain
open. Stage 3 host-side modules and the live protocol v3 UI IPC path are
implemented, host-tested, and live UI IPC is exercised as two separate
processes in the AArch64 QEMU emulator journey (L1..L5). All handset/hardware
gates and full 3C/3D remain open/unverified. No hardware validation is
claimed.

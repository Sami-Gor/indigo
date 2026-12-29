# Security Policy

This policy covers the code in this repository: `indigo-core`, `indigo-net`,
`indigo-ui`, `indigo-view-model`, `indigo-framing`, `xtask`, and the
build/test scripts. The full threat model and security-gate history live in
[THREAT_MODEL.md](THREAT_MODEL.md).

## Reporting a Vulnerability

Please report suspected vulnerabilities **privately**, not in a public issue,
through GitHub Security Advisories (private vulnerability reporting on the
repository's Security tab):

- https://github.com/Sami-Gor/indigo/security/advisories/new

If that page is not available for the repository, contact the maintainer
[@Sami-Gor](https://github.com/Sami-Gor) on GitHub and ask for a private
channel before sharing details.

No fixed response time is promised.

### What to include

- **Affected crate/component** — e.g. `indigo-core`, `indigo-net`, `indigo-ui`,
  `xtask`, or a specific module such as IPC framing (`protocol.rs`), the
  session/store layer (`store.rs`), or the QEMU test harness.
- **Reproduction steps** — the commit SHA you tested, the build features or
  QEMU stage if relevant, and the smallest sequence of actions that triggers
  the issue.
- **Impact** — what an attacker gains or what security property fails (e.g.
  isolation boundary, replay protection, rollback detection, memory hygiene).
- **Proof-of-concept** — test case, script, or log excerpt if you have one.

## Supported Versions

| Version | Supported |
| --- | --- |
| `main` (latest commit) | Yes — security fixes land here |
| Tagged releases | `indigo-framing` 0.1.0-alpha.4 is published on crates.io; repo prereleases exist through `v0.1.0-alpha.3`. No other crate is published. |

Only the current tip of `main` receives security fixes. This is pre-1.0 active
development; there are no backport branches or stable released versions to
patch at this time.

Audit fix #57 (framing decode/encode host mismatch) was fixed in
`indigo-framing` 0.1.0-alpha.4.

## Security Architecture & Threat Model Notes

The boundaries below are the ones implemented today. They are documented here
so reporters can judge whether a behavior is a bug or a known, deliberate
limitation. The full model, including historical Stage 0 findings and open
handset gates, is in [THREAT_MODEL.md](THREAT_MODEL.md).

### Process isolation (`indigo-core` vs `indigo-net`)

- `indigo-core` handles sensitive state and parsing: the Matrix crypto machine
  (`OlmMachine`), the encrypted store and session record under
  `/data/indigo-core`, and IPC framing/validation/reassembly. Under VioletOS
  it runs **without the network capability** (`Cap::Net` absent).
- At runtime `indigo-core` performs **fail-closed denial probes**: it attempts
  IPv4 and IPv6 TCP connects and UDP binds, and requires every socket syscall
  to fail with `EACCES` (errno 13). If any socket call succeeds, `indigo-core`
  reports the unexpected errno and exits with code 60 before doing any work.
  (The socket-construction calls in `indigo-core/src/bin/indigo-core.rs` exist
  only for these denial probes.)
- `indigo-net` is the network owner: it holds `Cap::Net`, terminates TLS 1.3
  with rustls, applies the egress guard (loopback, private, link-local,
  metadata, and other reserved ranges), and validates DNS answers before
  connecting.
- The two processes communicate only over VioletOS's capability-scoped IPC
  channel, granted mutually through boot-image `ipc:` grants.

### IPC framing & replay protection (protocol v3)

- `indigo-core/src/protocol.rs` and `indigo-net/src/protocol.rs` are kept
  byte-identical (CI compares them with `cmp`).
- Every IPC frame has an outer `u32` BE length followed by a 20-byte header:
  `version` (= 3), `msg_type`, `flags` (bit 0 = FIN), `reserved`, `request_id`,
  chunk `seq`, `reserved2`, `total_len`, and `session_seq`. Frames larger than
  `MAX_FRAME_PAYLOAD` (16,384 bytes) are rejected before allocation, and the
  remaining framing rules (version, message type, flags, reserved bytes,
  per-type body caps, chunk sequence and sizes) are enforced strictly during
  reassembly.
- Frames carry a **monotonic `session_seq` (`u32`)**: the sender stamps every
  frame with the next value (1, 2, 3, …, never reused; counter overflow fails
  closed) and the receiver tracks the last accepted value per session and
  direction. Any frame whose `session_seq` is not strictly greater than the
  last accepted one is rejected as a replay (`ProtocolError::Replay`) without
  advancing the receiver's counter, which rejects replayed and stale or
  out-of-order frames.
- **The IPC header is not cryptographically MAC'd.** `session_seq` is a
  replay/ordering control, not authentication. Peer identity and channel
  integrity are enforced by VioletOS's capability-scoped IPC channel.

### Live UI IPC (`indigo-ui` ↔ `indigo-core`)

- `indigo-ui` connects to `/dev/violet/ipc/connect/indigo-core`; `indigo-core`
  owns `/dev/violet/ipc/listen/indigo-core`. The mutual boot-image grants are
  in `stage3-live-apps/indigo-core/manifest.txt` (`ipc: connect
  indigo-net`, `ipc: accept indigo-ui`) and `stage3-live-apps/indigo-ui/manifest.txt`
  (`caps:` empty, `ipc: connect indigo-core`). The live-IPC QEMU image
  (`cargo xtask build stage3-live-ipc` +
  `cargo xtask package stage3-live-ipc`) packages those manifests with
  `indigo-core-live` as `/apps/indigo-core` and `indigo-ui-live` as
  `/apps/indigo-ui`; existing Stage 1/CP/Stage 3 E2E and 3C fixture image
  manifests are unchanged so those images remain valid.
  `indigo-ui` requests **no capabilities** (`caps:` empty), has no
  `Cap::Net`, no `/data` access and no key or token access; its only
  dependencies are `indigo-view-model`, `libc` (display/input ABI) and the
  existing workspace-pinned `zeroize` crate for `Zeroizing` command buffers.
  `indigo-core` keeps **no `Cap::Net`**, its stage image manifest keeps only
  `ipc: connect indigo-net`, and its default build still has no dependency on
  `indigo-ui`.
- **No protocol v3 change:** `indigo-core/src/protocol.rs` and
  `indigo-net/src/protocol.rs` remain byte-identical and unchanged. The UI
  channel carries messages in the existing bounded `MSG_SYNC_BATCH` message
  with a 10-byte UI envelope (`seq u64 BE || kind u16 BE`) plus a bounded JSON
  payload; UI←core uses kind `ViewModel` (ViewModel JSON) and kind
  `CommandAck` (empty payload, correlated by `request_id`); UI→core uses kind
  `Command` (`UiCommand` JSON for `SendMessage`, `VerifyDevice`, `Redact`).
  Command rejection uses the existing two-byte `MSG_ERROR` with `E_PROTOCOL`,
  `E_FRAME_TOO_LARGE` or `E_QUEUE_FULL`.
- **Bounds and fail-closed rules:** ViewModel ≤ 65,536 bytes (and ≤ 64
  transcript lines, 32,768 bytes per line, 16,384 bytes draft, 512 bytes
  banner), command payload ≤ 16,384 bytes (`SendMessage` text ≤ 8,192 bytes;
  identifiers ≤ 255 bytes; redaction reason ≤ 512 bytes). Core publisher
  queue is 4 snapshots, core command queue is 8, UI outbound queue is 16;
  overflow returns typed backpressure / `E_QUEUE_FULL` without evicting or
  growing unbounded. Malformed, oversized, replayed, wrong-direction,
  uncorrelated or unknown messages fail closed (client/server marked closed,
  no state change, no command queued) and no panics occur on hostile input.
  Before serving frames, `indigo-core` validates the runtime-injected peer
  identity line `violet-ipc 1 indigo-ui` and rejects any other peer.
- **Sanitized output and ownership:** `indigo-core` only publishes snapshots
  built through the single read-only `indigo_core::view::view_model` accessor
  (identity presence booleans, outbound queue count, sync backoff state as
  static system lines); it never places keys, tokens, user/device/room IDs or
  message bodies into a ViewModel. Core owns status/transcript/banner update
  semantics; `indigo-ui` preserves its local draft/cursor when applying
  updates and emits typed commands only. Serialized command payloads,
  envelopes and protocol frames are held in `Zeroizing` buffers; queued
  command strings are wiped on drop/error; no secret, token, key, identifier
  or message body is logged. Plaintext draft/transcript `String`s already in
  the UI state are not a new buffer type and follow the same heap-hygiene
  limits below.
- **Verification status:** the live UI IPC modules (`indigo-core/src/ui_ipc.rs`,
  `indigo-ui/src/ipc.rs`) and their bounds/fail-closed/backpressure/redaction/
  capability tests are host-tested. They are now also exercised end-to-end as
  **two separate processes** (`/apps/indigo-core` and `/apps/indigo-ui`, with
  distinct runtime PIDs) in the AArch64 QEMU emulator journey
  `cargo xtask live-ipc-e2e` (phases L1..L5, run by
  `.github/workflows/stage3-e2e.yml`). The journey asserts serial-log markers
  for core start/listening, peer identity acceptance, initial ViewModel
  publication, separate-process UI receipt/rendering, typed `SendMessage` +
  correlated ACK, fail-closed rejection of an oversized UI frame (`E_FRAME_TOO_LARGE`,
  server closed, no state change), clean exits and no command/identifier/secret
  leakage in the guest log. **Still emulator-only / unverified on hardware:**
  all handset/hardware behavior (touch/display/frame budget, secure boot and
  hardware entropy, Wi-Fi/radio, battery, USB Diagnostics, Fogona/Moto G Pure
  handset gates) remains unverified; the Gate 3C fixture app and combined
  Stage 3 E2E app still use fixture/combined emulator evidence, and full 3C/3D
  remain open. No hardware validation is claimed.

### Session rollback protection

- The encrypted `session.enc` record carries an `epoch` field, paired with the
  plaintext counter `/data/indigo-core/session-epoch`.
- On a fresh root (neither `session.enc` nor `session-key.enc` exists),
  `session-epoch` is initialized explicitly to `0` using the atomic write
  helper. If session or key material exists while `session-epoch` is missing,
  reads/loads fail closed with
  `StoreError::Corrupt("session_epoch_missing")`; they never fall back to `0`.
- On load, the claimed epoch must be strictly greater than the stored epoch;
  a lower or equal value fails closed with
  `StoreError::Corrupt("session_rollback")`. The stored epoch is never
  decreased.
- Both writes use atomic rename with file and directory fsync
  (`atomic_write`). The order is deliberate: on load, `session.enc` is first
  bumped (epoch + 1) and fsynced via atomic rename, **then**
  `/data/indigo-core/session-epoch` is updated and fsynced, and both complete
  before the session is returned/acknowledged.
- A crash between the two writes leaves the session record **ahead** of the
  epoch file rather than behind it, so the next load still passes the check
  and the invariant fails closed against rollback. An overflow of the epoch
  counter also fails closed.
- Scope note: this detects rollback of `session.enc` while `session-epoch`
  stays at the newer value. The accepted baseline is mirrored in
  `/data/indigo-core/session-epoch.manifest`, a MAC-sealed manifest (epoch
  header plus MAC under the session cipher; see
  `indigo-core/src/store.rs` around lines 36-46 and 334-363). A zeroed or
  lowered epoch file cannot reset a positive sealed baseline.
- The crypto store has its own manifest plus external-anchor rollback check
  (`indigo-core/src/store.rs:22-30`,
  `vendor/matrix-sdk-sqlite/src/integrity.rs:1-11`). The outbox has no
  rollback manifest or deletion/rollback detection yet (#54).
- Scope limit: rolling the whole `/data` volume back to a consistent older
  snapshot that includes `session.enc`, `session-epoch`, the sealed manifest,
  the crypto-store manifest/anchor, and outbox records is outside what these
  in-app checks can observe.

### Memory hygiene

- Inbound plaintext IPC payloads are wrapped in `Zeroizing<Vec<u8>>` (from the
  `zeroize` crate) and wiped on drop: `Message.body`, `RawFrame.data`,
  `Partial.buf` (the reassembly buffer), and `HttpReply.body`.
- Outbound and serialization buffers follow the same rule: IPC frames returned
  by `encode_message`/written by `write_message`, `AuthorizedRequest` bodies,
  encoded IPC request bodies and Authorization header lines, the temporary
  `Bearer` header copy, HTTP request heads, parsed `HTTP_REQUEST` auth/payload
  fields, raw/decoded HTTP response buffers, and session/config/outbox
  serialization temporaries are held in `Zeroizing` buffers or wiped with
  explicit `zeroize()`. Early returns, read/write errors, parser resets and
  `SYNC_STOP` drop these buffers after wiping.
- On parser reset and error paths, `Reassembler::reset` wipes the partially
  buffered plaintext in place before releasing the buffer, so rejected or
  aborted frames do not leave plaintext in the reassembler's heap buffer.
- The live UI IPC path follows the same rule: UI command serialization and
  envelope buffers use `Zeroizing`, outgoing frames are wiped by
  `protocol::write_message`, incoming `Message.body` is zeroized on drop, and
  queued command strings are wiped on drop or rejection in both the core
  handler and UI client. Error messages carry only static codes/reasons and
  never echo command text, identifiers or bodies.
- Related: the session access token is held in `SecretString`, the decrypted
  session plaintext is zeroized after parsing, and SAS bytes are kept in
  `Zeroizing`.
- This is heap-hygiene hardening, not an absolute guarantee: it does not cover
  copies made by the kernel, the IPC transport, the peer process, swap, core
  dumps, allocator behaviour, or intermediate allocations/serde temporaries
  during buffer growth or parsing. Verification is QEMU AArch64 only; the
  Stage 3 handset gates remain open.

## Out of Scope

- A compromised VioletOS kernel, hypervisor, or host OS, or a malicious process
  holding equivalent capabilities/privileges.
- Physical device extraction or hardware-level attacks (e.g. reading `/data`
  directly off the device).
- Vulnerabilities in upstream dependencies (e.g. `matrix-sdk-crypto`, `ruma`,
  `rustls`, `ring`, or vendored crates): please report those upstream. A heads-up
  to us so we can bump `Cargo.lock` is still welcome.
- Whole-volume rollback of `/data` to a consistent older snapshot (see the
  scope note above), including the session, crypto-store, and outbox state;
  the outbox currently has no rollback detection (#54).
- Issues in VioletOS itself; report those to the VioletOS maintainers.

# Security Policy

This policy covers the code in this repository: `indigo-core`, `indigo-net`,
`indigo-ui`, `xtask`, and the build/test scripts. The full threat model and
security-gate history live in [THREAT_MODEL.md](THREAT_MODEL.md).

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
| Tagged releases | None published yet |

Only the current tip of `main` receives security fixes. This is pre-1.0 active
development; there are no backport branches or released versions to patch at
this time.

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
  stays at the newer value. The epoch file is plaintext and not
  cryptographically authenticated; its integrity relies on the
  `/data/indigo-core` boundary. Rolling the whole `/data` volume back to an
  older snapshot that contains both files consistently is outside what this
  in-app check can observe.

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
- Whole-volume rollback of `/data` to a consistent older snapshot containing
  both `session.enc` and `session-epoch` (see the scope note above).
- Issues in VioletOS itself; report those to the VioletOS maintainers.

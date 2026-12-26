# Indigo

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-light.png">
    <img src="docs/assets/logo.png" alt="Indigo" width="420">
  </picture>
</p>

[![Indigo ARM64 CI](https://github.com/Sami-Gor/indigo/actions/workflows/indigo-arm64-ci.yml/badge.svg)](https://github.com/Sami-Gor/indigo/actions/workflows/indigo-arm64-ci.yml)
![Rust 1.98.1](https://img.shields.io/badge/rust-1.98.1-blue)
![Matrix](https://img.shields.io/badge/Matrix-0dbd8b?logo=matrix&logoColor=white)
![aarch64-unknown-linux-musl](https://img.shields.io/badge/target-aarch64--unknown--linux--musl-informational)
![Stage 2: complete (QEMU)](https://img.shields.io/badge/stage-2%20complete%20%28QEMU%29-brightgreen)
![Stage 3: emulator-verified; handset open](https://img.shields.io/badge/stage-3%20emulator--verified%3B%20handset%20open-yellow)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-support%20Indigo-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/skylinelab)

An end-to-end-encrypted Matrix client for VioletOS.

Indigo splits the client across capability-scoped VioletOS apps — a
network-denied crypto core, a network-only worker, and a minimal framebuffer
UI that holds no network, data-store or key capability — connected by bounded
protocol v3 IPC. See [THREAT_MODEL.md](THREAT_MODEL.md) for assets, adversaries
and residual limits.

## Demo

[![Watch the Indigo Explanation video on Vimeo](https://vumbnail.com/1258045596.jpg)](https://vimeo.com/1258045596)

## Architecture

| Crate / app | Role | Capabilities (manifest) | Holds / does |
|---|---|---|---|
| `indigo-core` (`/apps/indigo-core`) | crypto-core | `ipc: connect indigo-net` in stage images; the live two-process QEMU proof manifest (`stage3-live-apps/indigo-core/manifest.txt`) adds `ipc: accept indigo-ui`; **no `Cap::Net`** | `OlmMachine` identity, one-time and Megolm keys, cross-signing/device/verification state, encrypted SqliteCryptoStore + StoreCipher session record at `/data/indigo-core`, canonical access token, decryption/encryption (plaintext never leaves this app); publishes bounded sanitized `ViewModel` updates and receives typed UI commands (`SendMessage`, `VerifyDevice`, `Redact`) over the live UI IPC channel |
| `indigo-view-model` | shared view model + UI command schema | none (library) | Leaf crate containing the sanitized `ViewModel` types (`Status`, `LineKind`, `Line`, `ViewModel`), typed `UiCommand` schema, and their bounded JSON/envelope encoding; shared by `indigo-core` and `indigo-ui`; no keys/secrets, no network, filesystem, rendering or crypto dependencies |
| `indigo-net` (`/apps/indigo-net`) | net-worker | `caps: net`, `ipc: accept indigo-core` | TLS 1.3 / HTTP transport, egress guard, bounded HTTP and sync request/response bytes (opaque to net; CP4 uses classic `GET /v3/sync` with a bounded query), login password and bearer token transiently in zeroizing buffers wiped on drop/error/stop |
| `indigo-ui` | ui | `caps:` empty in the 3C fixture image; the live two-process QEMU proof manifest (`stage3-live-apps/indigo-ui/manifest.txt`) adds only `ipc: connect indigo-core`; **no `Cap::Net`, no `/data`, no key/token access** | Minimal deterministic framebuffer view (720×1600, rows <32 never written; status bar, transcript, input, on-screen keypad); renders only, never opens sockets, holds keys or reads `/data`. Live IPC client (`indigo_ui::ipc::UiClient`) receives bounded sanitized `ViewModel` updates and emits typed commands over protocol v3 (bounded outbound queue, fail-closed on malformed/oversized/unknown messages). The live path is exercised as **two separate processes** (`/apps/indigo-core` and `/apps/indigo-ui`, distinct PIDs) in the AArch64 QEMU emulator journey (`tools/run_live_ipc_e2e.py`, L1..L5); the Gate 3C fixture app still defaults to deterministic fixture view models, and handset/hardware execution and full 3C sign-off remain pending/unverified |

The shared sanitized view model and typed `UiCommand` schema live in the leaf
`indigo-view-model` crate; `indigo-core` and `indigo-ui` both depend on it, so
default `indigo-core` builds have no dependency on `indigo-ui`. The test-only
`e2e-proof` feature optionally enables the existing Stage 3 E2E UI module.

`indigo-core` ↔ `indigo-net` talk over `/dev/violet/ipc/connect/indigo-net` ↔
`/dev/violet/ipc/listen/indigo-net` with protocol v3: 20-byte header carrying
a monotonic `session_seq` (u32 BE, per session and direction) for replay
protection over VioletOS's capability-scoped IPC channel, bounded frames
(16 KiB payload, 64 KiB request, 256 KiB response/sync, 1 MiB receive queue),
strict validation before allocation. `indigo-core` has no HTTP/TLS/socket
dependency at all.

`indigo-ui` ↔ `indigo-core` use a second VioletOS IPC channel
(`/dev/violet/ipc/connect/indigo-core` ↔ `/dev/violet/ipc/listen/indigo-core`)
over the **unchanged** protocol v3 framing (`protocol.rs` stays byte-identical
in `indigo-core` and `indigo-net`). Mutual grants live in
`stage3-live-apps/indigo-core/manifest.txt` (`ipc: connect indigo-net`,
`ipc: accept indigo-ui`) and `stage3-live-apps/indigo-ui/manifest.txt`
(`caps:` empty, `ipc: connect indigo-core`). The live-IPC QEMU image
(`scripts/build-stage3-live-ipc-aarch64.sh` +
`scripts/package-stage3-live-ipc-aarch64.sh`) packages these staged manifests
with `indigo-core-live` as `/apps/indigo-core` and `indigo-ui-live` as
`/apps/indigo-ui` (plus the unchanged Stage 1 `indigo-net` manifest peer);
existing Stage 1 / CP / Stage 3 E2E and 3C fixture manifests stay unchanged.
`tools/run_live_ipc_e2e.py` boots that image and asserts serial-log markers
for the two-process flow: core start/listening, peer identity accepted,
initial `ViewModel` published, separate `indigo-ui` PID receives and renders
it, typed `SendMessage` + correlated ACK, a deliberately oversized frame
rejected fail-closed by core, and clean exits with no content/identifier
leakage. Each UI message travels in the existing
bounded `MSG_SYNC_BATCH` message as a 10-byte envelope (`seq u64 BE || kind
u16 BE`) plus bounded JSON. UI←core messages are `ViewModel` updates; UI→core
messages are typed `UiCommand`s and are acknowledged or rejected with the
existing `MSG_ERROR` codes. Caps/queues: ViewModel ≤ 64 KiB (64 transcript
lines, 32 KiB per line, 16 KiB draft, 512 B banner), command ≤ 16 KiB, core
publisher queue 4, core command queue 8, UI outbound queue 16; a full queue
returns backpressure/`E_QUEUE_FULL`, and malformed, oversized, replayed,
wrong-direction or unknown messages fail closed. The core validates the
injected `violet-ipc 1 indigo-ui` peer identity line before serving frames and
never puts keys, tokens or identifiers into a ViewModel. Command/envelope and
wire buffers are zeroized; no message bodies or identifiers are logged.

## Status

### Core Isolation & Stage Progression Hold

- `indigo-core` runs with **no `Cap::Net`**; network access goes only through
  bounded IPC to `indigo-net`, which holds `caps: net` and the egress guard.
- IPC is **protocol v3** (20-byte header): every frame carries a monotonic
  `session_seq` (u32 BE) for replay protection over VioletOS's
  capability-scoped IPC channel; a frame whose `session_seq` is not strictly
  greater than the last accepted value is rejected without advancing the
  receiver.
- IPC and request/response buffers that carry plaintext or secrets
  (`Message.body`, `RawFrame.data`, `Partial.buf`, `HttpReply.body`,
  protocol frames, `AuthorizedRequest` bodies/header lines, HTTP request heads
  and raw/decoded HTTP response bodies) are wrapped in `Zeroizing` or wiped
  explicitly on drop, parser reset, early returns and read/write error paths.
  This is heap-hygiene hardening; swap, core dumps and allocator copies are
  outside its guarantee.
- Session rollback protection: the encrypted `session.enc` carries an epoch
  paired with `/data/indigo-core/session-epoch`; on load the record is bumped
  and fsynced via atomic rename before the epoch file is updated and fsynced,
  so a crash leaves the record ahead rather than behind and fails closed
  against rollback. A fresh root (no `session.enc`/`session-key.enc`)
  initializes `session-epoch` to `0` explicitly; if session or key material
  exists but `session-epoch` is missing, loading fails closed with
  `E_STORE_CORRUPT` (`session_epoch_missing`). A consistent whole-volume
  rollback of `/data` remains outside this in-app check.
- Stage progression is held at **host-side Stage 3**: jittered sync backoff,
  encrypted capped outbound queue, stable transaction ids with retry
  classification and privacy defaults in `indigo-core`. The live UI IPC path
  is implemented and **exercised as two separate processes in the AArch64
  QEMU emulator**: `indigo-core` has a bounded `ViewModel` publisher and typed
  command handler (`indigo_core::ui_ipc`), and `indigo-ui` has the matching
  client, state-update merge and command emitter (`indigo_ui::ipc`). The
  two-process emulator journey (`tools/run_live_ipc_e2e.py`, phases L1..L5)
  proves ViewModel delivery/rendering, a typed `SendMessage`/ACK round-trip
  and fail-closed rejection of an oversized frame from a distinct
  `indigo-ui` PID. This remains **emulator-only**: the minimal framebuffer
  view's Gate 3C fixture evidence still uses deterministic fixture view
  models; Stage 3 device execution, full handset sign-off and hardware
  validation remain open/unverified.

### Verified Baseline vs. Open Gates

- Verified baseline: suites **indigo-core 116, indigo-net 40, indigo-ui 33,
  indigo-view-model 5, xtask 12** (0 failed); `Cargo.lock` has 286 packages
  and builds use `--locked` (the UI IPC client reuses the existing pinned
  `zeroize` crate; no new package was added).
- Verification is still **QEMU AArch64 only** so far; there is no device
  execution.
- **Open gates (not closed):** **3C layout/input verified on emulator**
  (minimal `indigo-ui` fixture-driven view; the live UI IPC client/server path
  is also exercised as two separate processes in the AArch64 QEMU emulator
  journey `tools/run_live_ipc_e2e.py`, L1..L5; 3C fixture evidence in
  [`output/stage3-emulator-results.md`](output/stage3-emulator-results.md));
  **full 3C (handset touch/display/frame budget) pending**, **3D handset
  pending**, Stage 3 device execution, and the Fogona (Moto G Play 2024) and
  Moto G Pure handset gates. Handset verification is requested in
  [#6](https://github.com/Sami-Gor/indigo/issues/6).
- **Still emulator-only / unverified on hardware:** the live UI IPC
  two-process journey, the Stage 3 E2E journey, all framebuffer/touch/frame
  budget behavior, Wi-Fi/WPA3, radio, battery, USB Diagnostics, hardware
  entropy/secure boot and the Fogona/Moto G Pure handset gates. No hardware
  validation is claimed.

### Licensing & Hygiene in Place

- **Apache-2.0:** [LICENSE](LICENSE), [NOTICE](NOTICE), and
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- `.githooks` pre-commit hook, `tools/check_public_hygiene.sh`,
  `tools/scan_secrets.sh`, docs, `xtask`, and `cargo audit`.
- [SECURITY.md](SECURITY.md): private vulnerability reporting via GitHub
  Security Advisories; no fixed response-time SLA.
- CI gates: ARM64 clippy `--all-targets -- -D warnings`, public-hygiene,
  Stage 3 E2E + live-IPC two-process journey
  (`.github/workflows/stage3-e2e.yml`), and secret-scan (gitleaks).

### Stage progression

- **Stage 0 — done:** crate shells, AArch64 probe, syscall and threat-model docs.
- **Stage 1 — done (QEMU AArch64):** isolated `indigo-core` (zero `Cap::Net`)
  and `indigo-net` (`Cap::Net`) over capability-scoped IPC; egress guard
  blocks loopback, private and link-local ranges plus DNS rebinding and
  redirects; bounded TLS 1.3 proxy of `/_matrix/client/versions`.
- **Stage 2 — complete through CP4 (landed on `main` at `8088c7fa736e2cffb98214be139acda637cef84f`):**
  - **CP0** — design, pinned toolchain and dependency set ([STAGE2_DESIGN.md](STAGE2_DESIGN.md)).
  - **CP1** — in-memory `OlmMachine` (identity, one-time keys, sign/verify,
    Olm/Megolm roundtrip) and full-duplex IPC (PING/PONG, multi-chunk
    SYNC_BATCH; the wire header was later upgraded from the original v2
    layout to protocol v3).
  - **CP2** — persistent encrypted `SqliteCryptoStore` (low-memory config,
    passphrase, `synchronous=FULL`, DELETE journal because WAL `-shm` fails on
    VioletOS `/data`), `StoreCipher` session record
    (`session-key.enc` + `session.enc`), single-instance guard, and a
    two-boot SIGKILL crash/reboot proof (5 real SIGKILLs mid-write, store
    integrity and identity/Megolm recovery, stale-boot guard reclaim).
  - **CP3** (pre-rewrite commit, no longer available) — password/token login and encrypted session restore
    through `indigo-net` against the local throwaway test homeserver; live
    sync request over capability-scoped IPC; wrong passphrase fails closed
    (`E_STORE_UNLOCK`).
  - **CP4** (pre-rewrite commits, no longer available; merged on `main` at `8088c7fa736e2cffb98214be139acda637cef84f`) — minimal classic
    `GET /v3/sync` parse + `next_batch` persistence in the encrypted crypto
    store, `/keys/query` cross-signing status, spec-correct `m.sas.v1` SAS
    (ephemeral X25519 + HKDF-SHA256 via vodozemac), explicit-only
    device/cross-signing trust, and a QEMU two-boot round-trip proving trust
    and `next_batch` survive reboot.
  - **Closeout:** AC1–AC8 met; suites **indigo-core 104, indigo-net 40**;
    saved guest-log secret scans and `/data` plaintext scans report 0 hits.
- **Stage 3 — merged, host-side + emulator-exercised (device execution still open):**
  jittered sync backoff, encrypted capped outbound queue, stable transaction
  ids with retry classification and privacy defaults in `indigo-core`;
  host-side only, not yet run on a device. Landed a minimal `indigo-ui`
  framebuffer view for Gate 3C **layout/input verified on emulator**
  (3C-01..05, fixture view models, host-rendered frame hashes matched,
  screenshots in `output/stage3-3c/`) and implemented the live protocol v3 UI
  IPC path (core ViewModel publisher + typed command handler; UI client +
  state update + command emitter). The live path is now **exercised as two
  separate processes in the AArch64 QEMU emulator**: `tools/run_live_ipc_e2e.py`
  boots the `stage3-live-apps/` manifest image and asserts L1 core start +
  initial ViewModel, L2 distinct-PID `indigo-ui` receives/renders it, L3 typed
  `SendMessage` + ACK, L4 oversized frame rejected fail-closed by core, and
  L5 clean exits/no leaked content; it is run in
  `.github/workflows/stage3-e2e.yml` alongside the Stage 3 E2E journey.
  **Full 3C (handset touch/display/frame budget) pending. 3D: handset
  pending. Not closed.** The Stage 3 E2E journey (`tools/run_stage3_e2e.py`, P1..P7:
  first boot -> session create -> TLS 1.3 message round-trip -> lock/unlock
  -> reboot/resume -> stanza persistence -> clean shutdown) is **PASS
  (emulator journey)** with evidence in `output/stage3-e2e.json` /
  `output/stage3-e2e.md` and screenshots in `output/stage3-e2e/`; it is
  enforced by `.github/workflows/stage3-e2e.yml`. Full 3C/3D remain open and
  the handset-only checks stay pending in `tools/e2e/hil.md` +
  `tools/run_stage3_hil.py` (SKIPs cleanly without a device).

All verification is QEMU AArch64 only so far; the live UI IPC path is
exercised as two separate processes in the AArch64 QEMU emulator journey and
otherwise host-tested, but has **no hardware/device run**. Stage 3 device
execution remains open. **3C: layout/input verified on emulator (indigo-ui
minimal fixture-driven view; live UI IPC exercised as a two-process emulator
journey); full 3C (handset touch/display/frame budget) pending. 3D: handset
pending. Not closed.** The Fogona (Moto G Play 2024) and Moto G Pure handset gates remain
**OPEN** — handset verification is requested in
[#6](https://github.com/Sami-Gor/indigo/issues/6).

## Toolchain

- **Rust 1.98.1** (`rust-toolchain.toml`: channel `1.98.1`, targets
  `aarch64-unknown-linux-musl` and `aarch64-unknown-none`, profile minimal);
  edition 2021, workspace MSRV 1.96; release profile `panic = "abort"`,
  `lto = "fat"`, `opt-level = "z"`, `strip = true`, AArch64 static-PIE with
  RELRO and `no-unwind.ld`.
- **matrix-sdk 0.21** sans-io crates: `matrix-sdk-crypto = "=0.21.0"`,
  `matrix-sdk-sqlite = "=0.21.0"` (path-vendored in `vendor/matrix-sdk-sqlite`
  with only the DELETE-journal change, `bundled` SQLite),
  `matrix-sdk-store-encryption = "=0.21.0"`; `ruma = "=0.18.0"`, vodozemac
  0.12.0, `tokio` (`rt`/`time`/`sync` only, no `net`), `zeroize`.
- C toolchain for bundled SQLite and ring: **LLVM/clang 18.1.8** (Homebrew
  `llvm@18` on macOS, pinned upstream tarball in the container) plus the
  VioletOS musl 1.2.5 sysroot (`MUSL_SYSROOT` or
  `$VIOLETOS_DIR/build/cas/musl/*/sysroot`).
- VioletOS pinned at `262b9f2ac2a462dc34b758f72cc566b5e422dd0c`
  ([violetos-pin.txt](violetos-pin.txt)).
- `Cargo.lock` is committed; builds use `--locked` (286 packages).
  `cargo audit --file Cargo.lock` reports 0 vulnerabilities, 0 warnings.

## Building

> Fastest way to check the repo on a host (no QEMU, no VioletOS checkout):
> `cargo test --locked`
> Runs the host test suites (indigo-core 116, indigo-net 40, indigo-ui 33, indigo-view-model 5, xtask 12).
> Emulator and handset checks are in the sections below.

Prerequisites: a Rust 1.98.1 toolchain with the `aarch64-unknown-linux-musl`
target, and a VioletOS checkout at the pinned commit (set `VIOLETOS_DIR`). The
build scripts find Homebrew `llvm@18` or the pinned LLVM path in the container;
`build-stage1-aarch64.sh` uses the NDK clang by default (`ANDROID_NDK_HOME`,
otherwise `~/Library/Android/sdk/ndk/28.2.13676358`).

```sh
# Host tests and dependency audit
cargo test --locked --workspace
cargo audit --file Cargo.lock

# The QEMU guest runners are xtask subcommands (`cargo xtask probe`,
# `cargo xtask stage1`, `cargo xtask stage2-cp1`..`stage2-cp4`, each taking an
# optional [image-dir]; `cargo xtask run <kind>` is a legacy alias). The
# original root Python scripts remain in the tree until the stage workflows
# are switched to xtask.

# Stage 1: build, package into the QEMU image, run the guest proof
VIOLETOS_DIR=/path/to/violetos ./scripts/build-stage1-aarch64.sh
VIOLETOS_DIR=/path/to/violetos ./scripts/package-stage1-aarch64.sh
VIOLETOS_DIR=/path/to/violetos cargo xtask stage1

# Stage 2 CP1: build (cp1-proof features) and run against a CP1-packaged image
VIOLETOS_DIR=/path/to/violetos ./scripts/build-stage2-cp1-aarch64.sh
VIOLETOS_DIR=/path/to/violetos cargo xtask stage2-cp1

# Stage 2 CP2: build, package (test-only unlock file + Home visibility patch),
# and run the two-boot crash/reboot proof
VIOLETOS_DIR=/path/to/violetos ./scripts/build-stage2-cp2-aarch64.sh
VIOLETOS_DIR=/path/to/violetos ./scripts/package-stage2-cp2-aarch64.sh
VIOLETOS_DIR=/path/to/violetos cargo xtask stage2-cp2

# Stage 2 CP3/CP4 need the throwaway test homeserver state
# (cargo xtask homeserver start + cargo xtask homeserver test-config):
# CP3: password login + encrypted session restore
VIOLETOS_DIR=/path/to/violetos ./scripts/build-stage2-cp3-aarch64.sh
VIOLETOS_DIR=/path/to/violetos ./scripts/package-stage2-cp3-aarch64.sh
VIOLETOS_DIR=/path/to/violetos cargo xtask stage2-cp3

# CP4: minimal /sync + SAS + trust two-boot round-trip
VIOLETOS_DIR=/path/to/violetos ./scripts/build-stage2-cp4-aarch64.sh
VIOLETOS_DIR=/path/to/violetos ./scripts/package-stage2-cp4-aarch64.sh
VIOLETOS_DIR=/path/to/violetos cargo xtask stage2-cp4

# Stage 3 E2E journey (needs the throwaway test homeserver running):
# P1 first boot -> P2 session -> P3 TLS 1.3 message round-trip -> P4 lock/unlock
# -> P5 reboot/resume -> P6 stanza persistence -> P7 clean shutdown
VIOLETOS_DIR=/path/to/violetos bash scripts/build-stage3-e2e-aarch64.sh
VIOLETOS_DIR=/path/to/violetos bash scripts/package-stage3-e2e-aarch64.sh
python3 tools/run_stage3_e2e.py --image ~/violetos/build/sel4/qemu-aarch64 \
  --json output/stage3-e2e.json

# Live-IPC two-process journey (emulator only; no homeserver needed):
# L1 core starts + publishes ViewModel -> L2 separate indigo-ui PID renders it
# -> L3 typed SendMessage + ACK -> L4 oversized frame rejected fail-closed
VIOLETOS_DIR=/path/to/violetos bash scripts/build-stage3-live-ipc-aarch64.sh
VIOLETOS_DIR=/path/to/violetos bash scripts/package-stage3-live-ipc-aarch64.sh
python3 tools/run_live_ipc_e2e.py --image ~/violetos/build/sel4/qemu-aarch64 \
  --json output/live-ipc-e2e.json
python3 tools/run_stage3_hil.py   # handset bench stub; SKIPs with no device
```

The CP1 image is packaged the same way as Stage 1 (`VIOLET_INITFS_EXTRA`
pointing at an `apps/` directory with the CP1 ELFs, `VIOLET_OPEN_EXTRA_APPS`
set to `stage1-apps`, then `make qemu-image` in the VioletOS tree).

Container builds and the cross-platform reproducible Stage 1 wrapper are
documented in [docs/ci-reproducibility.md](docs/ci-reproducibility.md)
(validated for Stage 1; the CP2.5 sysroot requirement for bundled SQLite
is implemented in the wrapper and Dockerfile). The ARM64 CI workflow is
`.github/workflows/indigo-arm64-ci.yml`; the Stage 3 E2E journey workflow is
`.github/workflows/stage3-e2e.yml`. The throwaway Synapse test
homeserver and its checks are documented in
[docs/test-homeserver-runbook.md](docs/test-homeserver-runbook.md) and
[docs/test-homeserver-validation.md](docs/test-homeserver-validation.md).

## Security

- **Isolation:** `indigo-core` has no `Cap::Net` — network access goes only
  through bounded IPC to `indigo-net`, which is the only app with `caps: net`
  and enforces an egress guard (loopback/private/link-local blocked, DNS
  answers pinned, redirects refused). All frames and fields are bounded and
  validated before allocation; failures close.
- **Accepted limit — bearer token in `indigo-net`:** because `indigo-net`
  terminates TLS, it transiently holds the bearer access token (in the
  `Authorization: Bearer …` header for each proxied request and in zeroizing
  buffers for the active sync/session request and per-request grants) and the
  login password inside the login request body. Neither is ever persisted or
  logged; the copies we allocate (request bodies/headers, parsed request
  fields, raw/decoded HTTP responses and protocol frames) are zeroized on
  completion, error paths, `SYNC_STOP` and exit. This is heap-hygiene hardening,
  not an absolute guarantee: swap, core dumps and allocator/kernel copies are
  outside it; verification remains QEMU AArch64 only and handset gates remain
  open. The canonical
  access token lives in `indigo-core` (memory, and encrypted in the session
  record created in CP2 and restored from CP3 onward). E2EE private keys (identity, one-time, Olm/Megolm,
  cross-signing) and decrypted plaintext never leave `indigo-core`; net sees
  Matrix metadata and ciphertext envelopes only, and every token grant is
  capped at `MAX_TOKEN` = 1,024 bytes.
- **At rest:** encrypted `SqliteCryptoStore` and `StoreCipher` session record
  under `/data/indigo-core`; wrong-passphrase, tampered, missing and rolled-back
  state fail closed; a fresh root initializes `session-epoch` to `0` and a
  missing epoch with existing session/key material fails closed
  (`E_STORE_CORRUPT session_epoch_missing`); `/data` is scanned in the QEMU
  tests for plaintext leaks; a single-instance guard prevents concurrent store
  access. Whole-volume rollback of `/data` remains outside this in-app check.
- **Logs:** guest logs are scanned for canary bodies, passwords, the unlock
  passphrase, token prefixes, `Authorization`/`Bearer`, SAS secrets and
  `matrix.org` — zero hits at CP1/CP2/CP3/CP4; the CP4 guest `/data` plaintext
  scan also reports 0 hits.
- **Residual TCB:** the VioletOS Open Runtime remains the enforcement point
  for capability-scoped IPC; a compromised runtime is out of scope. The
  Fogona and Moto G Pure handset gates are still open.

## License

Indigo is licensed under the Apache License, Version 2.0. See
[LICENSE](LICENSE) for the full license text, [NOTICE](NOTICE) for the
license notice, and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for
third-party attributions.

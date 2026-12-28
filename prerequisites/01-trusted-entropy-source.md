# VioletOS prerequisite 1: trusted entropy source with boot readiness and fail-closed behaviour

**Status:** Historical draft prerequisite for Indigo Phase 1 (kept for
design history; implemented in VioletOS pin `262b9f2a`; Stage 1 and Stage 2
are complete at `main` `8088c7fa736e2cffb98214be139acda637cef84f`).
**VioletOS pin inspected:** `d9f0570444750935f523c82b4be00dde09140e4e`.
**Stage 0 baseline preserved:** this document does not change the Stage 0
probe, its image, or its recorded results (Indigo baseline: pre-rewrite commit, no longer available). At the
time of this draft, no Matrix identity keys were generated and Stage 1 had
not yet begun.

## 1. Why this prerequisite exists

Indigo needs cryptographically unpredictable bytes for Olm/Megolm identity
and session keys, TLS ephemeral keys, local database keys, and nonces. A
working `getrandom(2)` syscall is not enough if the bytes come from a seed
that is not a trusted entropy source.

### Current VioletOS implementation (source references)

- The Open Runtime has one HMAC_DRBG (SHA-256) used for `getrandom`,
  `/dev/urandom`, `AT_RANDOM`, address-space layouts, SNTP nonces, and
  Storage's first-boot key material:
  - `runtime/open/entropy.rs:1-16` — module contract and the explicit note
    that no hardware source reaches the Open Runtime.
  - `runtime/open/entropy.rs:23-39` — `Drbg` with `seeded` and
    `pub hardware`; starts unseeded and `hardware: false`.
  - `runtime/open/entropy.rs:75-85` — `seed()` and `reseed()`; only
    `reseed()` sets `hardware = true`.
  - `runtime/open/entropy.rs:99-119` — `fill()` refuses an unseeded
    generator and leaves output untouched on failure.
  - `runtime/open/entropy.rs:132-189` — `Jitter`/`gather`: timer jitter is
    credited at half a bit per qualifying sample until 256 bits, or
    32,768 samples. This is the only boot seed today.
  - `runtime/open/sys.rs:674-696` — `entropy_collect()` samples the timer
    across yields and logs only `entropy: seeded from timer jitter (...)`;
    `entropy_boot()` calls it.
- Boot and consumer paths:
  - `runtime/open/mod.rs:580-584` — `entropy_boot()` then
    `data::unlock(&mut entropy)`; the Open Runtime does not first require
    hardware-seeded state.
  - `runtime/open/mod.rs:1027-1032` — app start draws `AT_RANDOM` and
    layout, retries `entropy_collect`, and refuses the app with
    `no entropy to start an app` if still unseeded.
  - `runtime/open/syscall.rs:1192-1214` — `getrandom` returns `EIO` if
    `fill()` fails; bounds 256 KiB per call; checks writable range.
  - `runtime/open/device.rs:3140-3148` — `/dev/urandom` and `/dev/random`
    read up to 64 KiB from the same DRBG and return `EIO` if unseeded.
  - `runtime/open/volume.rs:138-152` — Storage has no generator; Open
    Runtime sends 96 random bytes in `UNLOCK` (zeros if `fill()` fails,
    because the return value is ignored). Storage only rejects all-equal
    bytes when *making* a new root key (`services/storage/mount.rs:146-165`,
    `DATA NO ENTROPY`); `mount.rs:540` also maps that error.
  - `services/bluetooth/process.rs:92-99,180-186` and
    `services/bluetooth/seed.rs:1-93` — Bluetooth service has its **own**
    timer-jitter-seeded DRBG, in a separate address space; it refuses to
    pair until seeded (`services/bluetooth/README.md:55-62`, “No pairing before the
    seed”).
- Trusted sources exist today, but **only Radio** can reach them:
  - **QEMU:** `tools/run.py:147` attaches
    `rng-random,filename=/dev/urandom` to `virtio-rng-device` on
    `virtio-mmio-bus.16`. `targets/qemu/tls_platform.c:1-64` implements a
    virtio-rng reader for Radio (`radio_entropy`), and
    `image/packages/build.py:610-618` compiles that file only into the
    Radio package. The Open Runtime, Bluetooth, and Storage never map it.
  - **Moto G Pure (`ellis`):** the kernel extension's Ellis SMC table has
    `ELLIS_RANDOM` (`platform/sel4/board/wifi/table.h:8-14`,
    `platform/sel4/board/wifi/monitor.S:50-63`,
    `kernel/sel4/aarch64/monitor.S:57-66`). The supervisor validates four
    reply words in `ellis_random()` (`platform/sel4/board/wifi/user.h:55-60`)
    and serves the RNG **only** to `badge == RADIO`, key `0x405c`
    (`system/supervisor/supervisor.c:4128-4135`). Radio wraps it at
    `targets/moto-g-pure/wpa.rs:34-46` and `targets/moto-g-pure/ip/client.c:40-42`;
    `platform/sel4/board/wifi/invoke.h:11-13` makes the fixture return
    zero words (which `ellis_random` rejects).
  - **Moto G Play 2024 (`fogona`):** the ABL supplies `/chosen/rng-seed`.
    `targets/moto-g-play-2024/wlan/bootstrap.c:243-315` consumes it before
    entering seL4 (length >= 64, non-zero, not all-equal), copies it to the
    private Radio handoff page (`targets/moto-g-play-2024/wlan/memory.h:59-65`,
    `struct FgWlanHandoff.seed[64]`), and zeroes the FDT copy;
    `bootstrap.c:388-390` logs `wlan: boot entropy available N`.
    `targets/moto-g-play-2024/wlan/radio_platform.c:176-202` initializes
    Radio's BearSSL HMAC_DRBG from that seed and wipes the handoff page;
    `radio_random()` is Radio's API. The boot seed is boot-only (no
    handset runtime reseed source is wired) and never reaches the Open
    Runtime, Bluetooth, or Storage.

The result is the Stage 0 blocker: the AArch64 QEMU boot log showed
`[open] entropy: seeded from timer jitter (256 bits credited to 4736
samples)`, and the probe's working `getrandom` is a syscall smoke test, not
evidence of a trusted seed.

## 2. Required VioletOS behaviour

The following is normative; names of functions/parameters may be adjusted
to fit implementation, but the observable contracts and test outcomes must
hold.

### 2.1 One privileged source, multiple bounded consumers

1. VioletOS MUST expose one privileged entropy producer (either a
   dedicated entropy service component or the supervisor acting as a
   badge-checked service) that owns the platform source:
   - QEMU: the existing `virtio-rng-device` (test source, backed by the
     host's `/dev/urandom`; not a hardware root of trust).
   - Moto G Pure: the existing `ELLIS_RANDOM` secure-monitor call.
   - Moto G Play 2024: the existing ABL `/chosen/rng-seed`, delivered by
     the boot path to the producer rather than only to Radio. Because it
     is a boot seed, the producer MUST document that it is a per-boot seed
     with no runtime hardware reseed unless a runtime source is added.
2. The producer MUST read at least 256 bits (32 bytes; use the existing
   64-byte source buffer where available) into private memory, run a
   health check (exact length, not all-zero, not repeated/constant blocks;
   SHA-256 known-answer and DRBG self-test before use), and then deliver
   bytes over an explicitly granted capability/endpoint. On the handset
   the capability MUST be held by the producer, not by ordinary apps; the
   Radio-only restriction on `0x405c`/`FgWlanHandoff.seed` MUST be lifted
   by routing the source through the producer, not by giving Radio the
   sole seed.
3. Consumers are the components that currently own a DRBG or need fresh
   secret material:
   - Open Runtime (`runtime/open/entropy.rs` `Drbg` through
     `runtime/open/sys.rs`),
   - Bluetooth service (`services/bluetooth/process.rs`, `seed.rs`),
   - Storage's first-boot root key / new volume material (through the Open
     Runtime's `UNLOCK` path, `runtime/open/volume.rs`,
     `services/storage/mount.rs`).
   Each consumer MUST receive a fresh reseed (`Drbg::reseed`, setting
   `hardware = true`) or a distinct derived seed; no two consumers may
   receive the same bytes, and returned bytes MUST be wiped after use.
4. The delivery request MUST be non-wildcard and bounded:
   - owner/badge checked by the supervisor or producer (only the intended
     service endpoints; no app can call it directly);
   - request/response length bounded (e.g. 32–64 bytes per request; max
     total boot material documented);
   - one request at a time or explicitly serialized; unknown badge, bad
     length, truncated reply, timeout, or producer restart MUST fail
     closed (no partial output);
   - no entropy bytes in logs, crash dumps, or `/dev/violet/sys` status.
5. Timer jitter MAY remain as an additional `Drbg::stir` input or
   defense-in-depth, but MUST NOT set `hardware = true` and MUST NOT by
   itself satisfy readiness for: app start, `getrandom`, `/dev/urandom`,
   Storage key creation, or Bluetooth pairing/IRK/key generation.

### 2.2 Documented boot readiness

1. There MUST be a single, documented readiness state with these values
   (or equivalent unambiguous states): `UNINITIALIZED -> READY` or
   `UNINITIALIZED -> FAILED`. The state MUST be exposed to consumers by
   the producer; it is not inferred from a successful timer-jitter log.
2. Ordering is part of the contract:
   - The supervisor starts the producer before the Open Runtime's first
     `entropy_boot()`/`data::unlock()` and before the Bluetooth service's
     first request. The producer MUST publish `READY` only after the source
     read and health check in §2.1.2 complete.
   - On a normal ready boot the log MUST contain exactly one concise line
     naming the source and result, e.g.
     `entropy: ready source=virtio-rng bytes=64 health=ok` (or
     `source=ellis`, `source=abl-rng-seed`). It MUST NOT contain entropy
     bytes. The legacy line `entropy: seeded from timer jitter` MAY remain
     as a secondary line only if it explicitly says it is not the
     hardware seed, and MUST NOT be the only seed line.
   - The line MUST precede `/data` volume open formatting, any
     `started /apps/...` line, and `[open] ready` / `home: shown`.
3. **Deadline:** a ready or failed decision MUST be reached within a
   bounded boot time, no more than **5 seconds** after the producer starts
   (configurable for tests, documented in the source). Entropy collection
   MUST NOT spin for unbounded timer-jitter samples (the current
   `MAX_SAMPLES = 32768` jitter path can take a long time at service
   priority). Retries after a failure are allowed only within the same
   bounded window and only if the state remains `FAILED` until a health
   check succeeds.
4. `Drbg` MUST expose a predicate equivalent to
   `seeded_for_crypto() = seeded && hardware` (or a separate
   `hardware_ready()` used by every key/secret gate). Existing
   `seeded()`/`fill()` checks remain for non-key uses, but the crypto gate
   MUST require trusted hardware seeding. `runtime/open/entropy.rs:31-32`
   already has the `hardware` flag; it must become a gate, not a comment.

### 2.3 Fail-closed behaviour

If the producer cannot obtain a validated trusted seed within the
deadline, or the source is absent/reports zero/short/repeated data or an
I/O error, the system MUST fail closed:

- `getrandom(2)` returns `-EIO` (existing contract,
  `runtime/open/syscall.rs:1192-1214`); `/dev/urandom` and `/dev/random`
  return `-EIO` (`runtime/open/device.rs:3140-3148`).
- `Drbg::fill` leaves output untouched and returns false; no partial fill.
- Starting any open app fails with a clear logged error (`no entropy to
  start an app`, `runtime/open/mod.rs:1027-1032`); `AT_RANDOM` and layout
  randomness are not generated. No `home: shown` / app launch.
- Storage MUST NOT format a new volume or create a root key/salt from
  zeros or timer-jitter-derived bytes; `data::unlock` MUST not ignore the
  `fill()` result (`runtime/open/volume.rs:147` currently does), and
  `services/storage/mount.rs` keeps `DATA NO ENTROPY` as defense in depth.
- The Bluetooth service MUST keep `random() == false`, refuse pairing and
  must not create its IRK/nonces (`services/bluetooth/process.rs:92-99`,
  `seed.rs:75-92`; `services/bluetooth/README.md:55-62`).
- Boot continues to a deterministic diagnostic state/log line (e.g.
  `entropy: failed source=... reason=...`) and is **not** allowed to
  silently retry forever or fall back to timer jitter. A hang/watchdog
  reset is a failure of this prerequisite.
- After a `READY` state is reached, a later reseed failure MUST NOT erase
  already-seeded cryptographic state or roll back to timer jitter; it is
  logged and the existing DRBG continues until the next successful reseed.
- A failure MUST NOT expose whether the source returned bytes through
  return codes to ordinary apps beyond the documented `EIO`/failed-start
  behavior.

## 3. Suggested integration points

- **Producer:** either (a) extend the supervisor's badge-checked request
  handling, near `system/supervisor/supervisor.c:4128-4135`, with a new
  service key/operation for entropy seeded at boot and protected by a
  supervisor-held capability, or (b) add a small AArch64 entropy service
  package with one endpoint and one private heap, modelled on the network
  bridge (`services/net/README.md`) and Bluetooth service
  (`services/bluetooth/README.md`), granted to the Open Runtime/Bluetooth
  by the supervisor (`system/supervisor/supervisor.c` slot/grant pattern,
  e.g. `OPEN_SLOT_NET`/`OPEN_SLOT_BT`).
- **Open Runtime:** `runtime/open/entropy.rs` gains an explicit trusted
  readiness path; `runtime/open/sys.rs` replaces the timer-jitter boot
  call as the gate with a producer request + `reseed`; `getrandom`,
  `/dev/urandom`, app start, and volume unlock check the new predicate.
- **Bluetooth service:** `services/bluetooth/process.rs` obtains its
  reseed from the producer (not only `seed.rs` timer jitter) and keeps
  refusing pairing until hardware-seeded.
- **Storage:** existing 96-byte `UNLOCK` request stays; Open Runtime sends
  real hardware-backed bytes only when ready, and Storage refuses
  all-zero/constant material.
- **QEMU wiring:** `tools/run.py:147` already attaches the device; map the
  device to the producer instead of only Radio's
  `targets/qemu/tls_platform.c`, or factor the virtio-rng reader into the
  producer. Keep Radio's existing TLS entropy path working.

## 4. Acceptance tests

All host tests below run under `make test-unit` / `make test-integration`
(and therefore CI) per the repository's testing rules; QEMU checks extend
`targets/qemu/test_system.py` within its existing boots rather than adding
a new QEMU suite or `make test-*` target.

### 4.1 Host integration tests (fast, deterministic, `tests/integration`)

Add `tests/integration/scenarios/entropy.rs` (and unit cases in
`runtime/open/tests/memprot_host.rs` / `services/bluetooth` or a
`services/sentinel/tests` host test as needed), using the shipped
`runtime/open/entropy.rs`, `sys.rs`/consumer logic, and an in-memory
producer fake with controllable source modes.

1. **E1 — trusted reseed makes crypto ready; timer jitter does not.**
   - Inject 64 fixed bytes from a fake source; call the new boot-ready
     path. Assert `Drbg::seeded() == true`, `Drbg::hardware == true`,
     `seeded_for_crypto() == true`, and `fill()` returns bytes different
     from a second injected seed.
   - Run the existing timer-jitter `gather()` path (256 credited bits)
     with no source. Assert `hardware == false`, `seeded_for_crypto() ==
     false`, app start is refused, `getrandom`-equivalent returns `EIO`,
     and the log does not claim hardware readiness.
2. **E2 — every failure mode fails closed.**
   - For fake source modes `{missing, timeout after 5 s, io-error,
     short-read (<32 bytes), all-zero, repeated 16-byte block, self-test
     failure}`, assert within the 5 s bound:
     - producer/state is `FAILED` and a log line names source/status
       without bytes;
     - `getrandom` returns `EIO` and leaves buffer untouched;
     - `/dev/urandom` read returns `EIO`;
     - app start fails with `no entropy to start an app` and no app
       memory/`AT_RANDOM` is created;
     - Storage `UNLOCK`/new-volume path does not use zero/constant bytes
       (refuses with `DATA NO ENTROPY`; existing volumes are not wiped);
     - Bluetooth `random()` returns false and pairing/IRK creation is
       refused (`pair-failed`/no key bytes).
   - Assert timer-jitter abundance does not turn any of these into a
     ready state.
3. **E3 — consumer separation and ordering.**
   - With a deterministic source, boot the fake phone; assert the
     producer is called before the Open Runtime's `UNLOCK` and before
     any app start; assert Open Runtime, Bluetooth, and Storage requests
     receive distinct bytes/seeds (source call log) and each consumer
     wipes its temporary buffer if the host fake observes it.
   - Assert readiness log order: `entropy: ready` precedes
     `data::unlock`/`home`/`started`.
   - Assert a malformed/unknown-badge/short reply to a consumer is
     refused (fail closed) and no bytes are used.
4. **E4 — post-ready reseed failure does not weaken state.**
   - Reach `READY`, fill a sample, then fail the next reseed; assert no
     loss of existing seeded state, no switch to timer-jitter, and a
     logged failure; a successful later reseed changes subsequent
     output.

### 4.2 QEMU guest tests (extend `targets/qemu/test_system.py` boots)

1. **E5 — normal AArch64 boot uses the QEMU trusted test source.**
   - With the existing `tools/run.py:147` virtio-rng device, boot the
     AArch64 image. Assert the log contains
     `entropy: ready source=virtio-rng` (exact token documented by the
     implementation) before `[open] ready` and `home: shown`; assert it
     does not rely solely on `entropy: seeded from timer jitter`.
   - Launch the Stage 0-style probe (or existing guest test program) and
     assert `getrandom` returns distinct non-zero bytes and exits 0;
     existing `make test-system` layers still pass.
   - Assert the source/status line contains no entropy bytes and that
     `make test-system` still completes within its existing time budget.
2. **E6 — absent/failed source refuses boot cryptographically.**
   - Add a non-release test mode (same pattern as existing
     `VIOLET_SENTINEL_FAULT=1` / `net_fault_probe` image configs in
     `image/packages/build.py:474-483`) or launch QEMU without the
     virtio-rng device. Assert within <=5 s:
     - log contains `entropy: failed source=virtio-rng reason=...`;
     - no `home: shown`, no `started /apps/`, no `[open] ready`;
     - no new `/data` volume/root key was created (QEMU disk/root-key
       inspection as in `targets/qemu/test_system.py` encryption checks);
     - the boot completes to the diagnostic/locked state, not a hang or
       watchdog reset; exit status and log are deterministic.
   - Re-run the normal image (source present) and assert the existing
     `make test-system` pass line is unchanged.

### 4.3 Handset acceptance (documented hardware checks)

- **Moto G Pure (`ellis`):** build with the Ellis RNG; on a real handset
  boot log must show `entropy: ready source=ellis`, followed by distinct
  non-zero `getrandom` samples across two boots (log only a non-secret
  test prefix or hash, never keys). Build with `CONFIG_ELLIS_WIFI_FIXTURE`
  (zero RNG reply, `platform/sel4/board/wifi/invoke.h:11-13`) and verify
  the same E6 fail-closed log/no-app/no-key-letter outcomes.
- **Moto G Play 2024 (`fogona`):** verify the ABL seed is delivered to the
  producer and log shows `entropy: ready source=abl-rng-seed`; two boots
  produce distinct non-secret samples. Boot an image without a valid
  `/chosen/rng-seed` (or with a zero/constant seed) and verify
  `wlan: boot entropy available 0`/producer `entropy: failed` and E6
  fail-closed behavior; Radio TLS still works with the same producer.
- Record source, image hash, phone model/serial (non-secret), and logs
  in the handoff; hardware checks are not in CI.

### 4.4 Commands

```sh
# Fast host acceptance tests (CI via make test-unit too)
cd $HOME/indigo/violetos
make test-unit
tests/integration/run.sh entropy
# QEMU acceptance (existing boot, no new suite/target)
make test-system
```

**Exit criteria:** E1–E6 pass; no timer-jitter-only path can satisfy
`seeded_for_crypto`; normal handset/QEMU boots use the named trusted
source; failure modes produce the documented fail-closed outcomes; the
Stage 0 baseline probe still passes unchanged once re-run on the updated
image.

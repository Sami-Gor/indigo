# Stage 0 / Phase 1 report — Indigo on VioletOS (AArch64)

Date: 2026-12-22

Note: pin references in this report reflect the state at time of writing.

> **Historical snapshot (Stage 0 report).** The VioletOS `d9f05704` pin and
> Rust 1.91.1 toolchain recorded here are the Stage 0 baseline. Blockers A
> and B were resolved by the combined VioletOS pin `23da419e` at Stage 1
> (`STAGE1_REPORT.md`); the current toolchain pin is Rust 1.98.1 and Stage 2
> is complete through CP4 at `main` `8088c7fa736e2cffb98214be139acda637cef84f` (see `README.md`).

## 1. Pins and exact toolchain

- **VioletOS repository:** `https://github.com/Immortal-Protocols/VioletOS`
  at commit **`d9f0570444750935f523c82b4be00dde09140e4e`**
  (`2026-12-21 16:44:06 -0800`, “Enable the PL011 FIFO so QEMU drags stop
  lagging behind the pointer (#358)”). Recorded in `violetos-pin.txt`.
- **Rust (exact stable):** `rustc 1.91.1 (ed61e7d7e 2025-11-07)`, Cargo
  `1.91.1 (ea2d97820 2025-10-10)`, LLVM `21.1.2`, host
  `aarch64-apple-darwin`, target `aarch64-unknown-linux-musl`. Pinned in
  `rust-toolchain.toml`; `Cargo.lock` is committed (lockfile version 4,
  `rustls 0.23.49`, `ring 0.17.14`, `webpki-roots 1.0.12`,
  `getrandom 0.3.4`/`0.2.17`, no `matrix-sdk`, `rusqlite`, or UI crates).
  `Cargo.lock` SHA-256: `061f27d3542fa92203b0a49d1264ac998c41940c5628a7fd25c8f8ed064ab47a`.
- **VioletOS local test-only patch:** two edits, no runtime/kernel changes:
  - `apps/open/home/src/edit.rs`: add `"indigo-probe"` to `on_home` (an
    image app with a manifest is otherwise hidden from Home).
  - `targets/qemu/home_grid.py`: add `"indigo-probe"` to the scripted
    Home-grid lists so the test viewer can tap it.
  Saved as `patches/violetos-test-probe.patch`; applied in the working
  VioletOS checkout only.
- **Host prerequisites used** (fresh machine): `qemu 11.2.0`, `ninja`,
  `dtc` (Homebrew), Android NDK `28.2.13676358`, Rust 1.91.1 with
  `aarch64-unknown-linux-musl` and `aarch64-unknown-none`. The pinned musl
  tarball (`musl-1.2.5.tar.gz`, SHA-256
  `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`) was
  placed in `violetos/build/downloads/` from `sources.buildroot.net`
  because `musl.libc.org` timed out from this host; the hash matched
  VioletOS’s pinned digest. No VioletOS source was altered for this.

## 2. Workspace layout

```text
$HOME/indigo/
  Cargo.toml                 workspace: indigo-core, indigo-net, indigo-ui
  Cargo.lock                 committed lockfile
  rust-toolchain.toml        channel = "1.91.1", target musl aarch64
  indigo-core/               shell only (#![forbid(unsafe_code)])
  indigo-net/                shell + src/bin/indigo-probe.rs (Stage 0 binary)
  indigo-ui/                 shell only (#![forbid(unsafe_code)])
  probe-apps/indigo-probe/   app.txt + manifest.txt (caps: net)
  initfs-extra/apps/         prebuilt ELF injected into the image
  scripts/build-probe-aarch64.sh
  scripts/package-probe-aarch64.sh
  run_probe.py               boots the image and taps indigo-probe from Home
  SYSCALLS.md
  THREAT_MODEL.md
  patches/violetos-test-probe.patch
  violetos/                  pinned VioletOS checkout (build/ not committed)
```

Release profile in `Cargo.toml`:

```toml
[profile.release]
panic = "abort"
lto = "fat"
opt-level = "z"
strip = true
codegen-units = 1
overflow-checks = true
```

All three crate roots have `#![forbid(unsafe_code)]`. No OlmMachine,
Sliding Sync, SQLite, or UI code exists.

## 3. Exact build, packaging, and run commands

### 3.1 Baseline AArch64 system check

```sh
cd $HOME/indigo/violetos
git rev-parse HEAD
# d9f0570444750935f523c82b4be00dde09140e4e
make test-system
```

Result: **passed**, exit status **0** (the unmodified image was run first;
the same command was re-run after adding the probe and returned `TEST_SYSTEM_RC=0`). Final line:

```text
AArch64 system checked: verified boot (a changed kernel or root task and an old version refused), kernel,
supervisor and services, /data, the Open Runtime with its policy and Sentinel, the 720 x 1600 screen,
Home as a 64-bit program, a 64-bit program's signal handlers and posix_spawn, fork without CLONE_VM
and the 47-bit layout (vma::Layout64) in a 64-bit C program. Absent on AArch64: nothing
```

(`baseline-test-system.log`, not committed.)

### 3.2 Build the Indigo proof-of-life ELF

```sh
cd $HOME/indigo
./scripts/build-probe-aarch64.sh
```

The script compiles VioletOS’s `tools/relro_seal.rs` for AArch64, then runs
inside the workspace:

```sh
CC_aarch64_unknown_linux_musl=$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang \
AR_aarch64_unknown_linux_musl=$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-ar \
CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics" \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$SYS/lib/rustlib/aarch64-apple-darwin/bin/rust-lld \
RUSTFLAGS="-C linker-flavor=ld.lld -C target-cpu=cortex-a53 -C target-feature=-outline-atomics \
  -C relocation-model=pic -C link-self-contained=no -C link-arg=-pie \
  -C link-arg=--no-dynamic-linker -C link-arg=-static -C link-arg=-z -C link-arg=text \
  -C link-arg=-z -C link-arg=relro -C link-arg=$CRT/rcrt1.o -C link-arg=$CRT/crti.o \
  -C link-arg=$CRT/crtbeginS.o -C link-arg=-L$CRT -C link-arg=build/relro-seal.o \
  -C link-arg=$CRT/crtendS.o -C link-arg=$CRT/crtn.o \
  -C link-arg=-T/violetos/tools/no-unwind.ld" \
cargo build --release --locked --target aarch64-unknown-linux-musl --bin indigo-probe
```

Build exit status: **0** (`probe-rebuild.log`).

### 3.3 Package into the AArch64 image

```sh
cd $HOME/indigo
./scripts/package-probe-aarch64.sh
```

Equivalent core command:

```sh
cp $HOME/indigo/target/aarch64-unknown-linux-musl/release/indigo-probe \
   $HOME/indigo/initfs-extra/apps/indigo-probe
cd $HOME/indigo/violetos
VIOLET_INITFS_EXTRA=$HOME/indigo/initfs-extra \
VIOLET_OPEN_EXTRA_APPS=$HOME/indigo/probe-apps \
  make qemu-image
```

Package/build exit status: **0** (`probe-image-build.log`). Resulting image:
`violetos/build/sel4/qemu-aarch64/` (`initfs.cpio` has 51 files,
31,365,896 bytes; includes `apps/indigo-probe`, `@indigo-probe` manifest
with `caps: net`, and `indigo-probe<TAB>Indigo Probe` in `/apps/.home`).

**Why not `make test-open` / `open-test-apps`:** `targets/qemu/test_open.py`
forces `VIOLET_ARCH=aarch32` and `make test-open` builds the 32-bit image;
`targets/qemu/open-test-apps` is the AArch32 test set. The AArch64 system
(`make qemu-image` / `targets/qemu64/stack.py`) builds apps through
`tools/build_initfs.py` for `aarch64-unknown-linux-musl` and includes
`targets/qemu64/test-apps`; `VIOLET_OPEN_EXTRA_APPS` adds app folders, and
`VIOLET_INITFS_EXTRA` merges a prebuilt tree at the initfs root. The app
folder supplies `app.txt`/`manifest.txt`; `initfs-extra/apps/indigo-probe`
supplies the Cargo-built ELF. The local on_home patch makes the manifest-
bearing app visible on Home; `run_probe.py` uses `home_grid.viewer` with the
same geometry as `test_system.py`.

### 3.4 Run the probe in the guest

```sh
cd $HOME/indigo
VIOLET_EMULATOR_ACCEL=tcg ./run_probe.py
```

Run/script exit status: **0**. The QEMU guest ran `indigo-probe` as PID 115
and the Open Runtime logged `indigo-probe (pid 115) exited with status 0`.

## 4. ELF identity and release-gate result

- Path: `target/aarch64-unknown-linux-musl/release/indigo-probe`
- Size: **1,071,384 bytes** (1.02 MiB; under the 25 MB budget)
- SHA-256:
  **`a768ebe5e21d375b65eceb569ebb031dbb79bc0299ba92ce041d253cbe810380`**
- Format: `ELF 64-bit LSB pie executable, ARM aarch64`, static-pie linked,
  stripped.
- VioletOS `tools/elf_check.py` (`arch=aarch64`, `fixed_ok=set()`,
  `allow_fixed=False`): `problems: []`, release gate `[]` (PIE, PT_PHDR,
  PT_GNU_RELRO ending on page boundary with `violet:relro-seal:1` mark,
  no W^X segments, only relative relocations, no interpreter).
- Guest idle RSS was not measured in Stage 0.

## 5. Guest results (exact log lines)

Full guest log: `probe-guest.log` (not committed). Relevant lines:

```text
[open] entropy: seeded from timer jitter (256 bits credited to 4736 samples)
[open] time: synced=1 rounds 1/1 refused 0
home: opening indigo-probe
[open] started /apps/indigo-probe as pid 115 in 36 ms (220000 KiB free)
indigo-probe: stage=start arch=aarch64 host=matrix.org
indigo-probe: stage=getrandom result=ok bytes=32 distinct=true first8=ac92c40a815ebc10
indigo-probe: stage=urandom result=ok bytes=32 distinct=true
indigo-probe: stage=dns result=ok host=matrix.org ip=198.18.0.5 standin=true
indigo-probe: stage=tcp result=ok peer=198.18.0.5:443
indigo-probe: stage=tls result=ok version=TLSv1.3 cipher=TLS13_AES_256_GCM_SHA384 cert_verified=true
indigo-probe: stage=http result=ok status=200 path=/_matrix/client/versions body_bytes=1627 has_versions=true
indigo-probe: stage=isolation worker_net_allowed=true same_app_loopback=true cap_scope=per_app
indigo-probe: done exit=0
[open] indigo-probe (pid 115) exited with status 0 (2 ms to end)
```

**Probe exit status:** 0. Bounded deadlines: DNS 5 s, TCP connect 10 s,
TLS handshake 15 s, HTTP response 20 s. Explicit non-zero exit codes:
10 getrandom error, 11 `/dev/urandom` error, 12 zero/repeated RNG output,
20 DNS request error, 21 DNS timeout, 22 DNS response malformed/rcode,
23 no A record, 30 TCP connect error, 31 TLS config error, 32 TLS
handshake error/timeout, 33 negotiated version not TLS 1.3, 40 HTTP write
error, 41 HTTP read error/timeout, 42 HTTP status != 200, 43 malformed HTTP
response/body.

Interpretation of the checks:

- **getrandom / urandom:** API works and returned two distinct non-zero
  32-byte samples. **This is a smoke test only**, not proof of secure
  seeding. Provenance is recorded separately in `SYSCALLS.md` §3: the only
  boot seed is timer jitter (log: 256 bits credited to 4736 samples); no
  hardware source feeds the Open Runtime.
- **DNS:** direct UDP A query to `10.0.0.53:53` was intercepted by
  VioletOS’s resolver; answer was the per-app stand-in `198.18.0.5`
  (`standin=true`).
- **TCP/TLS/HTTP:** connected to the stand-in at port 443 (the network
  bridge translated it back to `matrix.org` through the host relay),
  completed a TLS 1.3 handshake with `TLS13_AES_256_GCM_SHA384` and
  certificate validation against bundled `webpki-roots` (TLS 1.2 disabled
  in the probe config), and got HTTP 200 from
  `/_matrix/client/versions` with a 1,627-byte body containing
  `"versions"`.
- **Isolation observation:** a worker thread in the same `caps: net` app
  could still create a UDP socket (`worker_net_allowed=true`) and same-app
  loopback UDP worked (`same_app_loopback=true`), consistent with the
  per-app-only capability policy.

## 6. Phase 1 findings beyond Stage 0

- **1.1 Syscall surface:** see `SYSCALLS.md`. Key hardening findings:
  `timerfd_*`, `pselect6`, `signalfd`, `inotify`, `clone3`, `waitid`,
  `recvmmsg`/`sendmmsg`, `execveat`, `preadv`/`pwritev` are ENOSYS or
  unconverted on AArch64; `seccomp`/`landlock` are no-op stubs; `flock` is
  a no-op; `fcntl` byte-range locks always grant; ordinary file
  `MAP_SHARED` mappings are not written back.
- **1.2 Network/radio constraints:** AArch64 uses component 28 network
  bridge (`services/net`, 1 MiB private heap) with 32 socket slots shared
  across apps, 8 KiB TX / 16 KiB RX rings per slot, per-app slot quotas;
  loopback is an in-runtime queue; DNS is per-owner stand-in
  `198.18.0.0/15` with A-record-only answers; no real IPv6; QEMU relay
  dials asynchronously with an 8 s host connect timeout (`tools/net_relay.py`).
  Guest testing verified one bounded TLS 1.3 GET; concurrent long-poll plus
  send, MTU/fragmentation, network flapping, and handshake latency
  distribution remain unmeasured and are recorded as unknowns.
- **1.3 Store/packaging:** inspected `apps/open/store/src/github.rs`,
  `tools/build_initfs.py`, `tools/elf_check.py`, `runtime/open/appstore.rs`.
  Store discovers GitHub repos (`topic:violetos`) and Releases, picks
  architecture-matching assets (`.vbdl` preferred, otherwise ELF, capped at
  512 MiB), validates VBDL1 headers, validates ELF architecture/W^X/PIE
  constraints, computes SHA-256 while streaming, stages chunks through
  `/dev/violet/sys` `install-app` commands, and passes the hash to
  APPSTORE. No publisher signature check was found in the inspected GitHub
  install path; release artifacts therefore need reproducible builds plus
  published SHA-256 and repository/HTTPS trust. Manifest format is optional
  `manifest.txt` with checked lines `caps:`, `data:`, `tmp:`, `serve:`,
  `why:`; app title comes from `app.txt`; Home/Store icons are keyed by app
  name. Design for reproducibility uses `rust-toolchain.toml`, committed
  `Cargo.lock`, `--locked`, and VioletOS package builds honor
  `SOURCE_DATE_EPOCH` (`image/packages/build.py:334`); Indigo’s probe script
  should still add path remapping and a reproducible double-build check
  before release packaging.
- **1.4 Dependency/attack surface:** `cargo tree --locked --target
  aarch64-unknown-linux-musl` for the skeleton contains only:
  `indigo-core/net/ui`, `getrandom 0.3.4` + `0.2.17`, `libc 0.2.192`,
  `cfg-if 1.0.5`, `rustls 0.23.49`, `ring 0.17.14`, `once_cell 1.21.4`,
  `untrusted 0.9.0`, `subtle 2.6.1`, `zeroize 1.9.2`,
  `rustls-pki-types 1.16.0`, `rustls-webpki 0.103.17`,
  `webpki-roots 1.0.12`, `cc` build dependencies (`find-msvc-tools`,
  `shlex`), and target-specific stubs (`r-efi`, `wasi`, `wasip2`,
  `windows-*`, `wit-bindgen`). No `matrix-sdk`/`rusqlite`/OpenSSL.
  `cargo audit --target-os linux --target-arch aarch64` (cargo-audit
  0.23.0, RustSec database 1,683 advisories): **exit 0, no
  vulnerabilities reported** for the 33 locked crates. `matrix-rust-sdk`
  feature minimization and SQLite build choice remain Stage 1/2 gates
  because those dependencies are deliberately absent now.

## 7. Blockers (stop before Stage 1)

1. **AArch64 launch:** **verified** — baseline `make test-system` passed and
   `/apps/indigo-probe` launched from Home and exited 0.
2. **Entropy provenance:** **BLOCKED / unverified for secure use.** Boot
   seed is timer jitter only (`[open] entropy: seeded from timer jitter
   (256 bits credited to 4736 samples)`); no hardware entropy source reaches
   the Open Runtime. A `getrandom` smoke test does not establish secure
   seeding for E2EE keys.
3. **Enforceable isolation:** **BLOCKED.** Per-worker network denial is
   not enforceable (capability check is per app slot/owner; threads share
   policy; `seccomp`/`landlock` are no-op stubs; guest worker socket
   succeeded). Separate-app IPC via loopback requires `AF_INET` sockets
   (`Cap::Net`) on both sides and `serve: apps` on the receiver, and
   there are no `AF_UNIX` pathname sockets or cross-app shared memory/FD
   channels; a zero-network crypto-core app therefore has no sanctioned IPC
   to a net-worker app. Additionally, the Open Runtime is shared TCB and
   isolation from a compromised Open Runtime is explicitly not done by
   VioletOS.

Per instructions, work **stops here** and does not proceed to Stage 1.

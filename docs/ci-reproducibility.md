# CI, container builds, and reproducibility

This document records the Stage 1 build environment (Dockerfile and
`scripts/ci/`), the reproducible cross-platform build wrapper, the macOS vs
container Stage 1 binary comparison (now bit-identical), the Stage 1 runner
timing (`cargo xtask stage1`, which replaced the retired root Python runner),
and what the ARM64 CI workflow assumes. Measurements below were taken
on 2026-12-22 at Indigo base commit (pre-rewrite commit, no longer available; worktree HEAD was also a pre-rewrite commit, no longer available on
branch `ci-repro`) with the VioletOS reference checkout at
`262b9f2ac2a462dc34b758f72cc566b5e422dd0c`. Stage 1 sources are unchanged from
pre-rewrite commit, no longer available; Agent D's Stage 2 `protocol.rs` files are not in this tree yet (base
caveat: this work sits on `ci-repro`, not on a merged `main`).

**Historical scope and current status (post-CP4, `main` `8088c7fa736e2cffb98214be139acda637cef84f`):** the
references above and below to `ci-repro`, `ci-repro-fixed`, base pre-rewrite commit, no longer available,
worktree HEAD (pre-rewrite commit, no longer available), and the old merge commit (pre-rewrite commit, no longer available) are historical
validation contexts. **The old merge (pre-rewrite commit, no longer available) remains HELD and was never
merged into `main` — do not treat it as merged.** The reproducible-build and
CP2.5 sysroot changes it carried were replayed linearly onto `main` as
pre-rewrite commits, no longer available and are present on `main` (`8088c7fa736e2cffb98214be139acda637cef84f`).
All measurements and test counts in this document are historical for that
Stage 1 / `ci-repro` tree; current `main` suites are indigo-core 166,
indigo-net 57, indigo-ui 52, indigo-view-model 7, xtask 44, indigo-framing 8
(334 tests, 0 failed).

**Bottom line:** Stage 1 is now **bit-reproducible across macOS arm64 and the
Linux arm64 container**. Both `indigo-core` and `indigo-net` are byte-identical
(same size and SHA-256; `cmp` exits 0):

| Binary | Size (bytes) | SHA-256 (macOS arm64 = Linux container) |
|---|---|---|
| `indigo-core` | 360,328 | `52c7913f92e1bb54d6e0abae78a19821fd8b68227845177005bbdeb84c0a5175` |
| `indigo-net` | 1,040,672 | `aeb8cb0a36d428f8b855f3c368f123e3cd888b0161f612833eb6568da18097c5` |

Both are stripped `ELF 64-bit LSB pie executable, ARM aarch64, static-pie
linked` binaries with 20 sections and **no `.comment` section** and no embedded
host paths. What made this work: one pinned C compiler version (LLVM/clang
18.1.8) on both hosts, path remapping + fixed `SOURCE_DATE_EPOCH`, removal of
the non-allocated `.comment` section, and — the non-obvious part — overriding
Cargo's host-dependent crate metadata hash in a `RUSTC_WRAPPER` (see
"Reproducibility scheme").

## Environment

| | macOS host | Container (`indigo-build-env:1.98.1`) |
|---|---|---|
| Host | macOS arm64 (Apple M1), 8 CPUs (darwin 25.5) | Docker Desktop 29.8.0 on the same Mac; Linux `aarch64` VM (`7.0.12-linuxkit`), 8 CPUs, 3.825 GiB RAM, no `/dev/kvm` |
| Base | macOS arm64 host | `ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09` |
| Rust | rustup toolchain `1.98.1` (`rustc 1.98.1 (48a229cea 2026-09-01)`, cargo `1.98.1 (797e8a9bc 2026-08-05)`) | same rustup version/toolchain |
| Rust targets | `aarch64-unknown-linux-musl`, `aarch64-unknown-none` (per `rust-toolchain.toml`) | same |
| rust-lld | `$SYSROOT/lib/rustlib/aarch64-apple-darwin/bin/rust-lld` (LLD 22.1.8, commit `52ed14fcd56a…`) | `$SYSROOT/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld` (LLD 22.1.8, commit `52ed14fcd56a…`) |
| C compiler for ring | Homebrew `llvm@18`: `/opt/homebrew/opt/llvm@18/bin/clang` — **LLVM/clang 18.1.8** | pinned upstream release tarball `clang+llvm-18.1.8-aarch64-linux-gnu.tar.xz` at `/opt/llvm-18.1.8/bin/clang` — **LLVM/clang 18.1.8** (SHA-256 below) |
| Archiver | `/opt/homebrew/opt/llvm@18/bin/llvm-ar` (18.1.8) | `/opt/llvm-18.1.8/bin/llvm-ar` (18.1.8) |
| C compiler flags | `--target=aarch64-linux-musl -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics` + `-ffile-prefix-map=…` (same both sides) | same |
| Cargo registry | `$HOME/.cargo` (remapped to `/cargo`) | `/usr/local/cargo` (remapped to `/cargo`) |
| Workspace / VioletOS | `$HOME/indigo-agent-f` → `/indigo`; `$HOME/violetos-agent-f` → `/violetos` | `/src/indigo` → `/indigo`; `/opt/violetos` → `/violetos` |
| `SOURCE_DATE_EPOCH` | `1797959253` (2026-12-22T17:07:33Z, base commit (pre-rewrite commit, no longer available) timestamp) | same default in the wrapper |
| `.comment` normalisation | `$SYSROOT/lib/rustlib/aarch64-apple-darwin/bin/rust-objcopy` (LLVM 22.1.8-rust-1.98.1) | `$SYSROOT/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-objcopy` (same) |
| VioletOS files | `$HOME/violetos-agent-f/tools/{relro_seal.rs,no-unwind.ld}` | `/opt/violetos/tools/…` from the named build context, hash-pinned in the Dockerfile |

On macOS, `llvm@18` was installed with Homebrew (`brew install llvm@18`, keg-only,
18.1.8); the wrapper defaults to `/opt/homebrew/opt/llvm@18/bin/{clang,llvm-ar}`.
Override with `CLANG_18`/`LLVM_AR_18` if needed. On Linux the Dockerfile no
longer installs Ubuntu's `clang-18` (18.1.3) or `musl-tools`; instead it unpacks
the pinned upstream LLVM 18.1.8 tarball (only `clang`, `clang-18`, `llvm-ar`
and clang's resource headers are kept; the 1 GB tarball is removed in the same
layer):

- URL: `https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/clang+llvm-18.1.8-aarch64-linux-gnu.tar.xz`
- SHA-256: `dcaa1bebbfbb86953fdfbdc7f938800229f75ad26c5c9375ef242edad737d999`
- Version check in the image: `clang 18.1.8 (http://git.linaro.org/toolchain/jenkins-scripts.git e5def089…)`
  vs Homebrew's `Homebrew clang version 18.1.8` (same LLVM release, different
  distro build string; only appears in the stripped intermediates' `.comment`).

`ring` 0.17.14's `build.rs` detects clang for `aarch64-unknown-linux-musl` and
passes `-nostdlibinc` + `RING_CORE_NOSTDLIBINC=1`, so ring's C code needs only
clang's own resource headers, not a musl sysroot.

## Reproducibility scheme

### Scripts

- `scripts/ci/build-stage1-reproducible.sh` — the single build entry point for
  both macOS and the container. It mirrors the linker/rustc flags of
  `scripts/build-stage1-aarch64.sh` (which is owned by another agent and left
  untouched), verifies the SHA-256 of the two VioletOS files, builds
  `build/relro-seal.o`, pins the C compiler/archiver, exports
  `SOURCE_DATE_EPOCH`, sets `RUSTC_WRAPPER`, runs `cargo build --release
  --locked --target aarch64-unknown-linux-musl --bin indigo-core --bin
  indigo-net --features indigo-net/violetos-standin`, then removes `.comment`
  from both ELFs. Extra arguments are forwarded to cargo (`-vv` works).
- `scripts/ci/rustc-repro-wrapper.sh` — `RUSTC_WRAPPER` used by the build
  wrapper (details below).
- `scripts/ci/build-stage1-in-container.sh` — thin container entry point that
  exports `VIOLETOS_DIR` (default `/opt/violetos`) and `exec`s the reproducible
  wrapper, so container and macOS builds cannot drift apart.

### 1. Fixed `SOURCE_DATE_EPOCH`

The wrapper exports `SOURCE_DATE_EPOCH=1797959253` by default; the value is a
hard-coded constant (the container build context excludes `.git`, so
`git log` is unavailable there). It equals the base commit (pre-rewrite commit, no longer available) timestamp
(`2026-12-22T17:07:33Z`), identical on both hosts. Neither cargo/rustc nor the
`cc` crate consumes it for ELF output today, but exporting it keeps any step
that opts in deterministic and documents the intended build time.

### 2. Path remapping (Rust and C)

`rustc-repro-wrapper.sh` appends, for every `aarch64-unknown-linux-musl`
compile:

- `--remap-path-prefix=$CARGO_HOME=/cargo`
- `--remap-path-prefix=<workspace>=/indigo`
- `--remap-path-prefix=<violetos>=/violetos`
- `--remap-path-prefix=$SYSROOT=/rust`

and the same prefixes are passed to the C compiler via `-ffile-prefix-map`
(`CFLAGS_aarch64_unknown_linux_musl`). The standalone `relro_seal.rs` rustc
invocation gets the `/violetos` and `/rust` remaps too. Result: panic/source
path strings in the final ELF contain only `/cargo/...`, `/indigo/...`,
`/violetos/...` and `/rust/...`; `strings` finds no `/Users`, `/src/indigo`,
`/opt/violetos`, `/usr/local` or `/rustup` in either binary.

### 3. One C compiler pin (LLVM/clang 18.1.8) and identical C flags

Both hosts export:

```sh
CC_aarch64_unknown_linux_musl=<llvm 18.1.8>/bin/clang
AR_aarch64_unknown_linux_musl=<llvm 18.1.8>/bin/llvm-ar
CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl -march=armv8-a -mcpu=cortex-a53 \
  -mno-outline-atomics -ffile-prefix-map=$CARGO_HOME=/cargo -ffile-prefix-map=$ROOT=/indigo \
  -ffile-prefix-map=$VIOLET=/violetos -ffile-prefix-map=$SYS=/rust"
```

Previously the container used musl-gcc (GCC 13.3.0) while macOS used NDK clang
19.0.1; now both use the same LLVM/clang major/minor/patch release 18.1.8.
With 18.1.8 on both sides, ring's 17 C files + 7 pregenerated asm objects have
byte-identical allocatable sections; the only differences left in the
intermediate `.o` files are non-allocated `.comment` (distro build string) and
DWARF debug sections (compiler build metadata `.debug_str` / `.debug_line_str`
etc.), which are stripped from / not linked into the final ELFs.

### 4. `RUSTC_WRAPPER` + deterministic crate metadata (the key fix)

After path remapping and matching clang, `indigo-core` was bit-identical but
`indigo-net` still differed (`.text`/`.rodata`/`.data.rel.ro`/`.rela.dyn`
sizes and content, including one extra panic-location string
`/cargo/.../rustls-0.23.49/src/quic.rs` in the container build), even though
all ring C object allocatable sections were identical. Investigation with
`cargo build -vv` showed that **Cargo's `-C metadata=<hash>` (crate
disambiguator) differs between hosts** (e.g. `metadata=cb0c6ab8…` on Linux vs
`metadata=8e2983ea…` on macOS for `rustls`), because Cargo mixes the rustc
host/toolchain identity into the hash. That changes Rust symbol names
(`extra-filename`/rlib names also differ), which feeds LTO/link ordering and
changed `indigo-net`'s layout and surviving panic strings.

The wrapper therefore:

- replaces Cargo's `-C metadata=<hash>` for target crates with a deterministic
  16-hex SHA-256 prefix of host-independent crate attributes:
  `name|crate-type|edition|opt-level|CARGO_PKG_VERSION|sorted --cfg list`
  (Cargo still controls output filenames via `-C extra-filename`);
- moves all host-path-dependent link arguments (self-contained musl CRT objects,
  `build/relro-seal.o`, `-T no-unwind.ld`, `-pie -static -z text -z relro
  --no-dynamic-linker` etc.) and remap prefixes into the wrapper instead of
  `RUSTFLAGS`, so the cargo-level `RUSTFLAGS` string is identical on both
  hosts:

```sh
RUSTFLAGS="-C linker-flavor=ld.lld -C target-cpu=cortex-a53 -C target-feature=-outline-atomics -C relocation-model=pic -C link-self-contained=no"
```

On macOS the wrapper also adds `$SYSROOT/lib` to `DYLD_LIBRARY_PATH` for its
rustc/rust-lld child (rustup's macOS `rust-lld` is dynamically linked against
`libLLVM.dylib`, which is not on its default rpath). On Linux rust-lld is
self-contained.

With deterministic metadata the two hosts produce byte-identical `indigo-core`
and `indigo-net`, while `librustls-*.rlib` etc. filenames remain host-dependent
(they are not part of the final binary).

### 5. `.comment` removal

Both `.comment` sections are removed after linking by the LLVM 22.1.8
`rust-objcopy` shipped inside the same rustc 1.98.1 sysroot
(`$SYSROOT/lib/rustlib/$HOST/bin/rust-objcopy --remove-section=.comment`,
run with `DYLD_LIBRARY_PATH`/`LD_LIBRARY_PATH=$SYSROOT/lib` because that helper
links the toolchain's `libLLVM`). `.comment` is non-allocated metadata that
holds the rustc version, the C compiler version ("Homebrew clang version
18.1.8" vs "clang version 18.1.8 (http://git.linaro.org/…)") and the linker's
compiled-in build path (`https://github.com/rust-lang/llvm-project.git` on
macOS vs `/checkout/src/llvm-project/llvm` on Linux). This was the *only*
cross-host difference in `indigo-core`; removing it (plus the deterministic
metadata) makes both ELFs byte-identical and keeps the loadable image unchanged.

## Dockerfile and container build

The Dockerfile installs Ubuntu 24.04's `build-essential`, `ca-certificates`,
`curl`, `git`, `pkg-config`, `xz-utils`, `python3`, `python3-venv`, and
`qemu-system-arm`, unpacks the pinned upstream LLVM 18.1.8 tarball (SHA-256
verified) into `/opt/llvm-18.1.8`, then rustup's exact `1.98.1` toolchain with
both `rust-toolchain.toml` targets. Ubuntu's `clang-18`/`lld-18`/`llvm-18` and
`musl-tools` were removed (they were 18.1.3 / GCC 13.3.0, a source of drift).
Image ID `sha256:cde7c564a219c1669b9e67219369cd7e91f60fa936a873f9ae532f46bccda5bd`,
size **2,099,487,253 bytes (~2.10 GB)** (slightly smaller than the previous
2.33 GB image despite the LLVM tarball). Rebuild from this tree took **2m 15s**:
apt package install 16.9 s; pinned LLVM layer (1 GB download ~15 s + SHA-256
verify + `tar -xJ` of the selected files) 77.7 s; rustup 1.98.1 install 10.6 s;
image export/unpack 24.1 s. The tarball is deleted in the same layer, leaving
~228 MB of LLVM files in `/opt/llvm-18.1.8`.

The two VioletOS files needed by the Stage 1 build come from a **named build
context** `violetos`, because `262b9f2ac2a462dc34b758f72cc566b5e422dd0c` is a
local branch commit (`indigo-phase1-combined`) on the reference checkout and is
not advertised by the public `Immortal-Protocols/VioletOS` remote (see the CI
blocker below). The Dockerfile and the build wrapper both verify both files by
SHA-256:

- `tools/relro_seal.rs`: `977f5b2118165b2a11363f8cc672ec931fe460fceb680fa78f6c99d6cceb62d1`
- `tools/no-unwind.ld`: `0bafd50e3014c0d4a091fb79aec7a01553af9c66236a4a6f401d82bcf702a87c`

```sh
# Build the image (arm64 host; Docker Desktop or native Linux arm64):
docker build \
  --build-context violetos=$HOME/violetos-agent-f \
  -t indigo-build-env:1.98.1 .

# Build Stage 1 inside the container and collect the ELFs:
mkdir -p build/docker-target-repro
docker run --rm \
  -v "$PWD/build/docker-target-repro:/out" \
  indigo-build-env:1.98.1 \
  bash -c 'set -e; bash scripts/ci/build-stage1-in-container.sh; \
    cp target/aarch64-unknown-linux-musl/release/indigo-core \
       target/aarch64-unknown-linux-musl/release/indigo-net /out/'
shasum -a 256 build/docker-target-repro/indigo-core build/docker-target-repro/indigo-net
```

`scripts/ci/build-stage1-in-container.sh` now delegates to
`scripts/ci/build-stage1-reproducible.sh`, so both hosts run the identical
wrapper.

## Build times and Stage 1 binaries: sizes and SHA-256

Clean rebuilds (`rm -rf target build/relro-seal.o` on macOS; fresh container
with the baked image and fresh `/src/indigo/target`):

| Host | cargo `Finished` | `real` (incl. `relro-seal.o`) | Notes |
|---|---|---|---|
| macOS arm64 (host) | 13.95 s | 14.72 s (`user 20.69`, `sys 2.39`) | crates already cached in `~/.cargo`; `target/` removed first |
| Linux container (Docker Desktop VM) | 11.61 s | 11.82 s (`user 18.49`, `sys 2.46`) | fresh container, includes `Updating crates.io index` + 20 crate downloads over network; no `/dev/kvm` |

Repeated clean macOS builds with the final wrapper produced the same SHA-256
values; a container build matched macOS bit-for-bit on the first run. (For
reference, the earlier F1 build with the old scripts took 17.67 s cargo on
macOS and 14.16 s cargo / 14.60 s real in the old container image.)

| Binary | macOS arm64 | Container Linux arm64 | Verdict |
|---|---|---|---|
| `indigo-core` | 360,328 bytes · `52c7913f92e1bb54d6e0abae78a19821fd8b68227845177005bbdeb84c0a5175` | 360,328 bytes · `52c7913f92e1bb54d6e0abae78a19821fd8b68227845177005bbdeb84c0a5175` | **bit-identical** (`cmp` rc 0) |
| `indigo-net` | 1,040,672 bytes · `aeb8cb0a36d428f8b855f3c368f123e3cd888b0161f612833eb6568da18097c5` | 1,040,672 bytes · `aeb8cb0a36d428f8b855f3c368f123e3cd888b0161f612833eb6568da18097c5` | **bit-identical** (`cmp` rc 0) |

Notable section sizes of the new `indigo-net` (identical both sides):
`.rela.dyn` 44,688; `.rodata` 297,718; `.text` 649,844; `.data.rel.ro`
39,144; `.got` 176; `.data` 2,792; `.shstrtab` 156. `indigo-core`:
`.rela.dyn` 8,448; `.rodata` 33,732; `.text` 306,372; `.data.rel.ro` 6,392;
`.got` 136. Neither has a `.comment` section (or any debug section).

### What differs in intermediates (and why it no longer matters)

- **ring C/asm `.o` files**: allocatable sections (`.text.*`, `.rodata`,
  `.eh_frame`, relocations, symbols) are byte-identical; only non-allocated
  `.comment` (Homebrew vs Linaro clang version/builder string) and DWARF debug
  sections (`.debug_str`, `.debug_line_str`, `.debug_info`, `.rela.debug_*`,
  compiler build metadata) differ. Neither reaches the stripped final ELF.
- **Cargo artifacts**: `libring-*.rlib`, `librustls-*.rlib` etc. filenames
  (`-C extra-filename`) and `target/.../build/ring-<hash>/` directories still
  differ across hosts because Cargo's fingerprint includes host identity; the
  wrapper normalises the rustc crate disambiguator (`-C metadata`) so the
  compiled symbols/LTO layout are host-independent, and cargo output paths are
  remapped or not embedded.
- **Final ELFs**: no differences; `.comment` gone; host paths gone (only
  virtual `/cargo`, `/rust`, `/indigo`, `/violetos` paths remain in panic
  strings). Previously (F1) `.comment` was the only `indigo-core` difference
  and `indigo-net` also differed in `.text`/`.rodata`/`.data.rel.ro`/`.got`/
  `.rela.dyn`/`.comment` due to NDK clang 19.0.1 vs musl-gcc GCC 13.3.0,
  `$CARGO_HOME` path strings, and Cargo metadata/symbol ordering.
- **Still unpinned environment**: apt package versions in the container (base
  digest pinned, packages not snapshot-pinned), the unpinned `rustup-init.sh`
  download (rustc version 1.98.1 itself is pinned), crates.io index state
  (`Cargo.lock` checksums pin crate contents), and the upstream LLVM tarball
  URL (content pinned by SHA-256; the URL must remain available). Pin apt
  snapshots / rustup-init checksum if byte-for-byte rebuilds of the build
  environment itself are required.

### Historical F1 results (before the fixes above)

At the base commit (pre-rewrite commit, no longer available) with NDK clang 19.0.1 on macOS and musl-gcc GCC
13.3.0 in the container, `indigo-core` differed only in `.comment` (360,576 B
`1da77a33…` vs 360,560 B `1e9022de…`) and `indigo-net` differed in code, data
and metadata (1,045,328 B `23cb5e04…` vs 1,047,592 B `9ad0db45…`), with
`.rodata` carrying `$HOME/.cargo/...` vs `/usr/local/cargo/...` paths.
Clean rebuilds on the same macOS host matched each other, confirming the
differences were cross-platform toolchain/input differences, not host
nondeterminism.

## Stage 1 runner timing (`cargo xtask stage1`)

The checked-in prebuilt image in the other worktree
(`$HOME/violetos-indigo-base/build/sel4/qemu-aarch64`) contains older
Stage 1 binaries (`indigo-core` 365,544 bytes, `indigo-net` 1,059,104 bytes) and
fails the Stage 1 runner's required output lines (`cargo xtask stage1`;
e.g. missing `tcp6_errno=13`), so
it was **not** used for the final timing. Instead, a throwaway copy
`build/timing-violetos/` (ignored) was made from the clean VioletOS reference
checkout at `23da419…`, the test patch
(`patches/violetos-test-stage1.patch`) was applied, the base worktree's
build artifacts were copied (read-only source; no writes to it), and
`scripts/package-stage1-aarch64.sh` rebuilt `qemu-aarch64` with the F1 macOS
Stage 1 binaries (`initfs.cpio` verified to contain `indigo-core` SHA-256
`1da77a33…` and `indigo-net` SHA-256 `23cb5e04…`). The image rebuild compiled
apps with `Finished release profile … in 2m 04s` (no `VIOLET_OPEN_SKIP`).
These timings are carried over from F1; they were **not** re-measured with the
new bit-identical Stage 1 binaries in F2.

Both hosts ran the same command against the same image:

```sh
# macOS (default acceleration: VIOLET_EMULATOR_ACCEL unset -> TCG)
cd $HOME/indigo-agent-f
VIOLETOS_DIR="$PWD/build/timing-violetos" cargo xtask stage1

# Container (same image bind-mounted; no /dev/kvm -> TCG)
docker run --rm -v "$PWD/build/timing-violetos:/violetos" \
  indigo-build-env:1.98.1 \
  bash -lc 'time env VIOLETOS_DIR=/violetos cargo xtask stage1'
```

| Host | QEMU | Run 1 | Run 2 | Run 3 | Result |
|---|---|---|---|---|---|
| macOS arm64 (host, TCG) | 11.2.0 (Homebrew) | 4.05 s | 3.59 s | 3.59 s | passed in guest |
| Linux container (Docker Desktop VM, TCG) | 8.2.2 (Ubuntu 1:8.2.2+ds-0ubuntu1.20) | 9.52 s | 9.25 s | — | passed in guest |

So the full guest test (boot, Home, launch `indigo-net` and `indigo-core`, IPC,
egress-guard checks, TLS 1.3 proxy to `matrix.org`, zeroization, exit checks)
takes about **3.6–4.1 s on macOS** and **9.3–9.5 s inside Docker on macOS**.
The container run is ~2.5× slower: Docker Desktop runs the Linux VM under the
macOS hypervisor, there is no `/dev/kvm` in the container so QEMU uses TCG, and
the container's QEMU is a different version (8.2.2 vs 11.2.0). This nested-VM
overhead should be expected for any QEMU-based test run inside Docker on macOS;
it does not reflect native Linux arm64 performance. (Build times inside the
container are less affected: cargo itself is native aarch64 Linux under the VM
and was actually slightly faster than macOS in the fresh measurement above.)

## ARM64 CI workflow review (`.github/workflows/indigo-arm64-ci.yml`)

### Blockers / findings

1. **Pinned VioletOS commit is not reachable from the default public remote
   (blocker for all four VioletOS jobs).**
   `violetos-pin.txt` is `262b9f2ac2a462dc34b758f72cc566b5e422dd0c` (40 hex,
   length/content valid). It is the tip of the local `indigo-phase1-combined`
   branch in the reference checkout. Verified on 2026-12-22: `git ls-remote
   https://github.com/Immortal-Protocols/VioletOS.git` advertises no `indigo-*`
   branch, fetching the SHA directly fails with `upload-pack: not our ref`, and
   a full heads+tags fetch does not contain the commit. The workflow's checkout
   step (`fetch --depth 1 origin "$commit"`, then a heads/tags fallback)
   therefore fails with `fatal: reference is not a tree`. **All four VioletOS
   CI checkout jobs (`violetos-test-unit`, `violetos-integration-entropy`,
   `violetos-integration-ipc`, `violetos-qemu-system`) stay blocked** until the
   pin commit is published to a reachable repo or the `violetos_repo` dispatch
   input points at a repo that contains it. (The Dockerfile build likewise needs
   a local checkout via `--build-context violetos=…`.)
2. **Indigo 1.98.1 target set.** The `cargo-test` job installed only
   `aarch64-unknown-linux-musl`, while `rust-toolchain.toml` lists both
   `aarch64-unknown-linux-musl` and `aarch64-unknown-none`. rustup reads the
   toolchain file in the checkout and would try to fetch the missing target.
   **Fixed:** install both targets.
3. **`cargo-test` relied on the runner image for a C compiler.** ring's C code
   needs `cc`; the job did not install `build-essential`. **Fixed:** install
   `build-essential`.
4. **Integration jobs were missing `openssl`.** `tests/integration/run.sh`
   calls `tools/run_unit_tests.py --integration-prep`, which generates the Wi-Fi
   PKI and OTA fixtures with the `openssl` CLI. **Fixed:** add `openssl` to the
   host build tools in the `entropy` and `ipc` jobs (and to `violetos-test-unit`,
   which also runs host tests that may build certs).
5. **Pin validation.** All four VioletOS checkout steps
   (`violetos-test-unit`, `violetos-integration-entropy`,
   `violetos-integration-ipc`, `violetos-qemu-system`) validate that
   `violetos-pin.txt` is 40 lowercase hex digits; `cargo-test` does not check
   out VioletOS.
6. **Toolchain consistency.** `INDIGO_RUST_TOOLCHAIN: "1.98.1"` matches
   `rust-toolchain.toml` (`channel = "1.98.1"`, `rust-version = "1.96"` in
   `Cargo.toml`). `RUST_TOOLCHAIN: "1.91.1"` matches VioletOS's
   `tools/violet_toolchain.py` (`PINNED_RUST = "1.91.1"`). Each job runs on a
   fresh runner, and VioletOS is checked out under `$RUNNER_TEMP/violetos`
   outside the Indigo workspace, so Indigo's `rust-toolchain.toml` does not
   override VioletOS's 1.91.1. Requests for 1.98.1 are exact versions, not
   channels. `rustup default` is redundant when `rust-toolchain.toml` is present
   but harmless.
7. **Nightly QEMU job.** The `schedule` (02:17 UTC) and `workflow_dispatch`
   gate is correct; `VIOLET_EMULATOR_ACCEL: tcg` is required on Linux (no
   HVF), and the LLVM 18 symlink loop plus `libclang-rt-18-dev` builtins glob
   match VioletOS's `tools/violet_toolchain.py`/`build_initfs.py` lookup on
   Ubuntu 24.04. `make qemu-image`/`make test-system` run with
   `VIOLET_OPEN_SKIP` excluding the heavy apps (`ladybird` and `music`; the
   only Go app in the image is `apps/examples/music_go`, which is skipped, and
   `targets/qemu/open-test-apps` are not part of `qemu-image`). Risks:
   `make setup` installs Python wheels from PyPI on arm64 (network; lxml/zopfli
   wheel availability), and the 90-minute timeout / runner disk are unverified
   for a cold `make qemu-image` + `make test-system`. `test-system` re-invokes
   the phony `qemu-image` target, which should be a fast incremental rebuild.
8. **Security/hygiene.** `actions/checkout` is SHA-pinned (v4.2.2),
   `persist-credentials: false`, `permissions: contents: read`, no secrets are
   used, and the test homeserver scripts are not run in CI. The
   `workflow_dispatch` `violetos_repo` input is passed via an environment
   variable and quoted in shell, so it is not shell-injectable. The container
   image copies the Indigo context (`.dockerignore` excludes `.git`, `target`,
   `build`, `__pycache__`, logs) and fetches the LLVM tarball by pinned SHA-256;
   no secrets are baked in.
9. **Protocol drift check (new step in `cargo-test`).** The `cargo-test` job now
   has a `Check protocol files stay in sync` step (after Rust install, before
   `cargo test`). It `cmp`s `indigo-core/src/protocol.rs` against
   `indigo-net/src/protocol.rs`; on drift it prints `diff -u` and exits 1. If
   only one file exists it fails; if both are absent (pre-Stage-2-protocol
   revisions, including this branch before Agent D's `stage2-core` is merged)
   it echoes a skip notice and exits 0. The step's shell logic was validated
   locally against read-only copies of Agent D's CP1 `protocol.rs` files
   (SHA-256 `b4d33f82…`, identical):

   | Case | Output | rc |
   |---|---|---|
   | both present, identical (D CP1 files) | `protocol drift check: OK (indigo-core/src/protocol.rs == indigo-net/src/protocol.rs)` | 0 |
   | temp copy of `indigo-net/src/protocol.rs` mutated with `// drift` | prints FAILED, unified diff hunks, `rc=1` | 1 |
   | both absent | `protocol drift check: … are not present in this revision; skipping` | 0 |
   | only `indigo-core/src/protocol.rs` present | `protocol drift check: missing indigo-net/src/protocol.rs` | 1 |

   The step has not been executed on GitHub Actions (see UNVERIFIED).

### What was validated locally vs UNVERIFIED

Validated locally on macOS arm64:

- Workflow YAML parses with Ruby (`YAML.load_file`); 5 jobs
  (`cargo-test`, `violetos-test-unit`, `violetos-integration-entropy`,
  `violetos-integration-ipc`, `violetos-qemu-system`); all 22 `run:` shell
  blocks pass `bash -n`; `scripts/ci/build-stage1-in-container.sh`,
  `scripts/ci/build-stage1-reproducible.sh` and
  `scripts/ci/rustc-repro-wrapper.sh` pass `bash -n`.
- Reproducible Stage 1 builds on macOS (Homebrew clang 18.1.8) and in the
  rebuilt container image (pinned LLVM 18.1.8) produce byte-identical
  `indigo-core` and `indigo-net` (hashes above; `cmp` rc 0); no `.comment`
  section; no host-specific paths in strings; both repeat cleanly on macOS.
- The drift step's shell logic passes/fails/skips as expected in a temp
  directory using copies of `$HOME/indigo-agent-d/...
  /protocol.rs` (read-only source worktree; not modified).
- `violetos-pin.txt` is 40 lowercase hex characters; the pinned commit is
  **not** on the public remote (blocker 1).
- `cargo test --workspace --locked` on macOS with Rust 1.98.1 passes
  (indigo-core 4 tests, indigo-net 16 tests; other targets 0 tests). On Linux
  this requires `Cargo.lock` to be kept in sync with `Cargo.toml` by the Stage 2
  changes (Agent D's area); `--locked` fails by design if stale.
- `rustup target list` confirms `aarch64-unknown-none` and `armv7a-none-eabi`
  exist for 1.91.1, and the 1.98.1 rustup toolchain with both targets installs
  in Ubuntu 24.04 arm64.

**UNVERIFIED (no GitHub Actions arm64 runner available here):**

- Execution of every job on `ubuntu-24.04-arm` (package availability, apt
  versions, runner image contents, timings, disk).
- GitHub Actions execution of the new protocol drift step itself (its shell
  logic was validated only locally at this historical point; the required
  `protocol.rs` files are now present on `main`).
- `violetos-test-unit`, `tests/integration/run.sh entropy|ipc`, and
  `make qemu-image` + `make test-system` on Linux ARM64.
- The pinned-commit checkout succeeding in CI (expected to fail until the
  commit is published — blocker 1).
- Native Linux arm64 Docker build (Docker image build/run was verified under
  Docker Desktop's Linux VM on macOS arm64). The Dockerfile's LLVM tarball
  download depends on the GitHub release URL staying available (content is
  SHA-256 pinned).
- `cargo xtask stage1` timings with the new Stage 1
  binaries (F1 timings carried over), and HVF-accelerated QEMU timing on macOS
  (`VIOLET_EMULATOR_ACCEL` was
  unset, so both timings are TCG).

## Reproducing the checks

```sh
# 1. Container image and Stage 1 build
cd $HOME/indigo-agent-f
docker build --build-context violetos=$HOME/violetos-agent-f \
  -t indigo-build-env:1.98.1 .
mkdir -p build/docker-target-repro
docker run --rm -v "$PWD/build/docker-target-repro:/out" indigo-build-env:1.98.1 \
  bash -c 'set -e; bash scripts/ci/build-stage1-in-container.sh; \
    cp target/aarch64-unknown-linux-musl/release/indigo-core \
       target/aarch64-unknown-linux-musl/release/indigo-net /out/'
shasum -a 256 build/docker-target-repro/indigo-{core,net}

# 2. macOS Stage 1 build (same wrapper; Homebrew llvm@18 18.1.8 required)
rm -rf target build/relro-seal.o
VIOLETOS_DIR=$HOME/violetos-agent-f bash scripts/ci/build-stage1-reproducible.sh
shasum -a 256 target/aarch64-unknown-linux-musl/release/indigo-{core,net}

# 3. Verify bit-identical + sections (Homebrew llvm-readelf)
cmp build/docker-target-repro/indigo-core target/aarch64-unknown-linux-musl/release/indigo-core
cmp build/docker-target-repro/indigo-net  target/aarch64-unknown-linux-musl/release/indigo-net
/opt/homebrew/opt/llvm@18/bin/llvm-readelf -SW \
  build/docker-target-repro/indigo-net | grep -i comment || echo "no .comment"

# 4. Local validation of the CI drift step (needs Stage 2 protocol files)
ruby -ryaml -e '
d=YAML.load_file(".github/workflows/indigo-arm64-ci.yml")
s=d["jobs"]["cargo-test"]["steps"].find{|x| x["name"]=="Check protocol files stay in sync"}
File.write("/tmp/drift-step.sh", s["run"])'
# in a temp dir with indigo-core/src/protocol.rs and indigo-net/src/protocol.rs:
(cd /tmp/proto-drift-test && bash /tmp/drift-step.sh)
```

Generated artifacts and logs from these checks live under the ignored
`build/` directory (`build/repro-mac-final.log`, `build/docker-stage1-repro.log`,
`build/docker-build-llvm1818.log`, `build/docker-target-repro/`,
`build/repro-container-{core,net}`, plus the earlier F1 logs/binaries).

## CP2.5: musl sysroot required on every build path (Stage 2 bundled SQLite)

Stage 2 CP2 made bundled SQLite unconditional (`matrix-sdk-sqlite` with the
`bundled` feature, which builds `libsqlite3-sys`/`sqlite3.c` from source), and
`blake3` also compiles C (`blake3_neon.c`). Both compile C for
`aarch64-unknown-linux-musl`, so **every** build path that produces the Stage 2
binaries now needs the pinned VioletOS musl sysroot headers:

- the reproducible wrapper on macOS (`scripts/ci/build-stage1-reproducible.sh`);
- the reproducible wrapper in the container (`scripts/ci/build-stage1-in-container.sh`);
- a plain `cargo build --target aarch64-unknown-linux-musl` on macOS.

This requirement was identified on the held merge (pre-rewrite commit, no longer available) (main +
`ci-repro`, which was never merged). The old `ci-repro` branch itself
(pre-rewrite commit, no longer available) was Stage 1 and had no SQLite. The sysroot requirement and fix are
now landed on `main` through pre-rewrite commits, no longer available (CP2.5).

### Sysroot pin

VioletOS musl 1.2.5 CAS entry `515613f01a3ec66b`:

- `$HOME/violetos-agent-d/build/cas/musl/515613f01a3ec66b/sysroot`
- identical copy: `$HOME/indigo-agent-b/musl-sysroot`
- in the image: `/opt/musl-sysroot`

It is pinned by `lib/libc.a` SHA-256
`4ec14de617a569ebc6a9c3865bc5514c88ccc86b1e2238fb4db45960fd2db8a8` and by a tree
hash `24d0caf051a0615f0938866a2dc816babf0816aef6198f75205295968dafcbe0`
(SHA-256 over the sorted `<sha256>  <path>` lines of every regular file).

The shared exports live in `scripts/ci/musl-sysroot-env.sh` (meant to be
sourced). It locates the sysroot (`MUSL_SYSROOT`, `/opt/musl-sysroot`, or the
sibling VioletOS / agent-b checkouts), verifies both hashes, and exports
`MUSL_SYSROOT`, the clang 18 / llvm-ar defaults, and
`CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl --sysroot=… -isystem …/include …"`.
On macOS it also points the musl target at the toolchain's `rust-lld`, because
plain cargo otherwise links with Apple ld, which rejects GNU ld options.

- `scripts/ci/build-stage1-reproducible.sh` sources this file on both hosts and
  then builds its own reproducible CFLAGS string:
  `--target=aarch64-linux-musl --sysroot=$MUSL_SYSROOT -isystem $MUSL_SYSROOT/include -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics`
  plus the existing `-ffile-prefix-map` remaps and
  `-ffile-prefix-map=$MUSL_SYSROOT=/musl`, identical on both hosts. It unsets the
  plain-build target `RUSTFLAGS`/CFLAGS defaults from the env file so they do
  not mask the wrapper's flags.
- The Dockerfile takes the sysroot from a named build context `musl-sysroot`
  and fails the image build if either hash differs:

  ```
  docker build --build-context violetos=/path/to/violetos-at-pin \
    --build-context musl-sysroot=$HOME/violetos-agent-d/build/cas/musl/515613f01a3ec66b/sysroot \
    -t indigo-build-env:1.98.1 .
  ```

### The blake3_neon.c / macOS SDK failure and fix

Without `--sysroot`, clang on macOS falls back to the macOS SDK headers. A plain
`cargo build --release --locked --target aarch64-unknown-linux-musl` on macOS
then fails in `blake3`:

```
warning: blake3@1.8.9: In file included from c/blake3_neon.c:1:
warning: blake3@1.8.9: /Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk/usr/include/sys/cdefs.h:1068:2: error: Unsupported architecture
```

(Before that, without a C compiler override, `ring` fails earlier with
`failed to find tool "aarch64-linux-musl-gcc"`.) In the Linux container the
symptom differs: `sqlite3.c` compiled without musl headers references `*64`
symbols (`open64`, `stat64`, …) that musl does not export, and the link fails.

Fix: source the shared env file before a plain macOS build:

```
source scripts/ci/musl-sysroot-env.sh
cargo build --release --locked --target aarch64-unknown-linux-musl
```

This succeeds. Plain cargo is **not** the reproducible path: from a clean
historical context of the held merge (pre-rewrite commit, no longer available) + CP2.5 fixes (never merged;
content re-landed at pre-rewrite commits, no longer available) it produced

| binary | plain macOS cargo | reproducible wrapper (macOS and container) |
|---|---|---|
| indigo-core | 3,986,936 B `38d98c65f57ce48f66cbd65d7c80560d1fbf23e4ab638055df75b5e0beae2bbd` | 3,423,416 B `fbc4da8f6523bb97f7d7fb2fe44fa46a6531d9891d5613fae393987afbe6e9d5` |
| indigo-net | 342,888 B `9719707ad4e746dfc4e58504e7d650075a5601656b33bbc0fb3193bffdc472d5` | 319,672 B `91aa23e6a1fc012c19550ab7877b9a3d6954a8f61081d9f9475bbe86bce656ca` |

because plain cargo does not apply the wrapper's path remaps, feature set
(`indigo-net/violetos-standin`), relro seal object, or `.comment` removal.

### CP2.5 verification (fresh `git archive` contexts)

Context (historical): `git archive` of a pre-rewrite commit, no longer available (the held merge, never merged)
with the four CP2.5 files
(`.dockerignore`, `Dockerfile`, `scripts/ci/build-stage1-reproducible.sh`,
`scripts/ci/musl-sysroot-env.sh`) overlaid from the `ci-repro` working tree.

- container: indigo-core 3,423,416 B `fbc4da8f6523bb97f7d7fb2fe44fa46a6531d9891d5613fae393987afbe6e9d5`,
  indigo-net 319,672 B `91aa23e6a1fc012c19550ab7877b9a3d6954a8f61081d9f9475bbe86bce656ca`
- macOS wrapper: identical to the container pair above.

### The ~740 MB `violetos/` Docker context trap

A VioletOS checkout placed (or symlinked) as `violetos/` inside the Indigo
worktree is ~740 MB. The original `.dockerignore` did not exclude it, so it was
sent as part of the main build context even though the Dockerfile only uses the
*named* context `violetos` for two files. Measured with `docker build
--progress=plain` on a context containing `violetos/` (740 MB on disk):

- before: `[internal] load build context` `transferring context: 718.92MB`
- after adding `violetos/`, `build/`, `target/`, `*.img`, `*.cpio`,
  `firmware/`, `**/firmware/`, `firmware-cache/`, `**/firmware-cache/` to
  `.dockerignore`: `transferring context: 3.92MB`

Keep VioletOS checkouts out of the Indigo tree, or rely on these ignore rules.

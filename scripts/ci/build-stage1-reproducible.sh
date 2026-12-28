#!/usr/bin/env bash
# Reproducible Stage 1 build wrapper for both macOS (arm64) and the Linux
# container (Dockerfile). It mirrors scripts/build-stage1-aarch64.sh's linker
# and rustc flags, but:
#   - pins one C compiler/archiver for ring's C/asm on both hosts (LLVM 18
#     clang + llvm-ar: Homebrew llvm@18 on macOS, Ubuntu clang-18/llvm-18 in
#     the container),
#   - remaps $CARGO_HOME, the workspace, VioletOS and the rustc sysroot to
#     virtual paths with --remap-path-prefix (and -ffile-prefix-map for C),
#   - exports a fixed SOURCE_DATE_EPOCH shared by both hosts,
#   - removes the non-allocated .comment section (rustc/linker/C-compiler
#     identity, which embeds host-specific linker build paths) with the
#     LLVM 22.1.8 rust-objcopy bundled in the same Rust 1.98.1 toolchain.
#
# scripts/build-stage1-aarch64.sh is intentionally left untouched (owned by
# another agent); this wrapper is the cross-platform build entry point.
# See docs/ci-reproducibility.md.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# Deterministic timestamp shared by macOS and container builds. Fixed constant
# (the container build context excludes .git, so git log is unavailable there);
# equals the base (pre-rewrite commit, no longer available) timestamp, 2026-12-22T17:07:33Z.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1797959253}"

# Locate the pinned VioletOS tool sources (relro_seal.rs, no-unwind.ld).
if [ -z "${VIOLETOS_DIR:-}" ]; then
  if [ -f /opt/violetos/tools/relro_seal.rs ]; then
    VIOLETOS_DIR=/opt/violetos
  elif [ -f "$ROOT/../violetos-agent-f/tools/relro_seal.rs" ]; then
    VIOLETOS_DIR="$(cd "$ROOT/../violetos-agent-f" && pwd)"
  else
    echo "VIOLETOS_DIR is not set and no default violetos checkout was found" >&2
    exit 1
  fi
fi
VIOLET="$VIOLETOS_DIR"

sha256sum_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Pin the two VioletOS files by hash, as the Dockerfile does, so host builds
# cannot silently use a different VioletOS revision.
RELRO_SEAL_SHA256=977f5b2118165b2a11363f8cc672ec931fe460fceb680fa78f6c99d6cceb62d1
NO_UNWIND_LD_SHA256=0bafd50e3014c0d4a091fb79aec7a01553af9c66236a4a6f401d82bcf702a87c
for f in "$VIOLET/tools/relro_seal.rs:$RELRO_SEAL_SHA256" \
         "$VIOLET/tools/no-unwind.ld:$NO_UNWIND_LD_SHA256"; do
  path="${f%%:*}"
  want="${f##*:}"
  [ -f "$path" ] || { echo "missing $path (set VIOLETOS_DIR)" >&2; exit 1; }
  got="$(sha256sum_of "$path")"
  [ "$got" = "$want" ] || {
    echo "hash mismatch for $path: got $got, want $want" >&2
    exit 1
  }
done

# VioletOS musl sysroot (pinned 515613f01a3ec66b), required on every build
# path since Stage 2 CP2 made bundled SQLite unconditional. Shared with the
# plain macOS `cargo build` path: source scripts/ci/musl-sysroot-env.sh.
# A caller-supplied CFLAGS value is kept; otherwise the env file's plain-build
# default must not mask the remapped flags below.
INDIGO_CALLER_CFLAGS="${CFLAGS_aarch64_unknown_linux_musl:-}"
# shellcheck source=scripts/ci/musl-sysroot-env.sh
source "$ROOT/scripts/ci/musl-sysroot-env.sh"
# The plain-cargo target RUSTFLAGS would replace this wrapper's RUSTFLAGS.
unset CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS
if [ -z "$INDIGO_CALLER_CFLAGS" ]; then
  unset CFLAGS_aarch64_unknown_linux_musl
fi

SYS="$(rustc --print sysroot)"
HOST="$(rustc -vV | sed -n 's/^host: //p')"
CRT="$SYS/lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained"
LLD="${RUST_LLD:-$SYS/lib/rustlib/$HOST/bin/rust-lld}"
if [ ! -x "$LLD" ]; then
  LLD="$(find "$SYS/lib/rustlib" -path '*/bin/rust-lld' -type f 2>/dev/null | head -n 1 || true)"
fi
[ -x "$LLD" ] || { echo "rust-lld not found under $SYS/lib/rustlib" >&2; exit 1; }
[ -f "$CRT/rcrt1.o" ] || {
  echo "missing self-contained musl CRT at $CRT (is aarch64-unknown-linux-musl installed?)" >&2
  exit 1
}

OBJCOPY="$SYS/lib/rustlib/$HOST/bin/rust-objcopy"
if [ ! -x "$OBJCOPY" ]; then
  OBJCOPY="$(find "$SYS/lib/rustlib" -path '*/bin/rust-objcopy' -type f 2>/dev/null | head -n 1 || true)"
fi
[ -x "$OBJCOPY" ] || { echo "rust-objcopy not found under $SYS/lib/rustlib" >&2; exit 1; }

# One C compiler/archiver for ring's C and pregenerated asm on both hosts:
# LLVM/clang 18.1.8 (Homebrew llvm@18 on macOS, pinned upstream
# clang+llvm-18.1.8-aarch64-linux-gnu tarball at /opt/llvm-18.1.8 in the
# container).
case "$(uname -s)" in
  Darwin)
    default_clang="${CLANG_18:-/opt/homebrew/opt/llvm@18/bin/clang}"
    default_ar="${LLVM_AR_18:-/opt/homebrew/opt/llvm@18/bin/llvm-ar}"
    ;;
  Linux)
    default_clang="${CLANG_18:-/opt/llvm-18.1.8/bin/clang}"
    default_ar="${LLVM_AR_18:-/opt/llvm-18.1.8/bin/llvm-ar}"
    ;;
  *)
    echo "unsupported host $(uname -s)" >&2
    exit 1
    ;;
esac
export CC_aarch64_unknown_linux_musl="${CC_aarch64_unknown_linux_musl:-$default_clang}"
export AR_aarch64_unknown_linux_musl="${AR_aarch64_unknown_linux_musl:-$default_ar}"
[ -x "$CC_aarch64_unknown_linux_musl" ] || { echo "C compiler not found: $CC_aarch64_unknown_linux_musl" >&2; exit 1; }
[ -x "$AR_aarch64_unknown_linux_musl" ] || { echo "archiver not found: $AR_aarch64_unknown_linux_musl" >&2; exit 1; }

# Remap host-specific source paths to virtual paths:
#   $CARGO_HOME  ($HOME/.cargo vs /usr/local/cargo) -> /cargo
#   workspace    ($HOME/indigo-agent-f vs /src/indigo) -> /indigo
#   VioletOS     ($HOME/violetos-agent-f vs /opt/violetos) -> /violetos
#   rustc sysroot (rustup toolchain) -> /rust
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
REMAP_FLAGS=(
  "--remap-path-prefix=$CARGO_HOME_DIR=/cargo"
  "--remap-path-prefix=$ROOT=/indigo"
  "--remap-path-prefix=$VIOLET=/violetos"
  "--remap-path-prefix=$SYS=/rust"
)

export CFLAGS_aarch64_unknown_linux_musl="${CFLAGS_aarch64_unknown_linux_musl:---target=aarch64-linux-musl --sysroot=$MUSL_SYSROOT -isystem $MUSL_SYSROOT/include -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics -ffile-prefix-map=$CARGO_HOME_DIR=/cargo -ffile-prefix-map=$ROOT=/indigo -ffile-prefix-map=$VIOLET=/violetos -ffile-prefix-map=$SYS=/rust -ffile-prefix-map=$MUSL_SYSROOT=/musl}"

mkdir -p "$ROOT/build"
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=2 -C panic=abort \
  -C relocation-model=pic -C codegen-units=1 --target aarch64-unknown-linux-musl \
  -C target-cpu=cortex-a53 -C target-feature=-outline-atomics \
  --remap-path-prefix="$VIOLET=/violetos" \
  --remap-path-prefix="$SYS=/rust" \
  "$VIOLET/tools/relro_seal.rs" -o "$ROOT/build/relro-seal.o"

# Host-specific link args and remap prefixes go through RUSTC_WRAPPER (not
# RUSTFLAGS): Cargo hashes the literal RUSTFLAGS string into each crate's
# -C metadata, so any host path in RUSTFLAGS would give macOS and the container
# different crate metadata hashes and different indigo-net output. RUSTFLAGS
# below is byte-identical on both hosts.
export INDIGO_REPRO_ROOT="$ROOT"
export INDIGO_REPRO_VIOLET="$VIOLET"
export INDIGO_REPRO_SYS="$SYS"
export INDIGO_REPRO_CARGO_HOME="$CARGO_HOME_DIR"
export INDIGO_REPRO_CRT="$CRT"
export RUSTC_WRAPPER="$ROOT/scripts/ci/rustc-repro-wrapper.sh"

export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$LLD"
export RUSTFLAGS="-C linker-flavor=ld.lld -C target-cpu=cortex-a53 -C target-feature=-outline-atomics -C relocation-model=pic -C link-self-contained=no"

cd "$ROOT"
# QEMU-only feature matching scripts/build-stage1-aarch64.sh (see its comment).
cargo build --release --locked --target aarch64-unknown-linux-musl \
  --bin indigo-core --bin indigo-net \
  --features indigo-net/violetos-standin "$@"

# Drop .comment: lld records its own build path (LLVM checkout URL on macOS vs
# /checkout/src/llvm-project on Linux), and rustc/ring add identity strings in
# host-dependent order. .comment is non-allocated metadata, so removing it with
# the same Rust-toolchain rust-objcopy keeps the loadable image unchanged.
OUT_DIR="target/aarch64-unknown-linux-musl/release"
for bin in indigo-core indigo-net; do
  if [ "$(uname -s)" = Darwin ]; then
    env DYLD_LIBRARY_PATH="$SYS/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" \
      "$OBJCOPY" --remove-section=.comment "$OUT_DIR/$bin"
  else
    env LD_LIBRARY_PATH="$SYS/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
      "$OBJCOPY" --remove-section=.comment "$OUT_DIR/$bin"
  fi
done

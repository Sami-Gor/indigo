#!/usr/bin/env bash
# Build the Stage 3 end-to-end journey apps for aarch64-unknown-linux-musl:
#   indigo-core (e2e-proof + test-homeserver) - UI + crypto-core + IPC client
#   indigo-net  (cp3-proof + e2e-proof + test-homeserver + violetos-standin)
# The e2e-only net path allow-list admits JUST the configured throwaway test
# room's PUT /send/m.room.encrypted/{txn} target, plus the planted loopback /
# link-local egress denials. protocol.rs is untouched.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/../violetos-indigo-base}"

SYS="$(rustc --print sysroot)"
CRT="$SYS/lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained"
LLD="$SYS/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
if [ ! -x "$LLD" ]; then
  LLD="$(find "$SYS/lib/rustlib" -path '*/bin/rust-lld' -type f 2>/dev/null | head -n 1 || true)"
fi
if [ ! -f "$CRT/rcrt1.o" ] || [ -z "$LLD" ] || [ ! -x "$LLD" ]; then
  echo "build-stage3-e2e: aarch64-unknown-linux-musl Rust target / rust-lld not installed (rustc $(rustc --version))" >&2
  exit 1
fi

# C compiler: Android NDK on macOS when present, otherwise the system clang
# (CI installs clang-18 + llvm-18 with unversioned symlinks).
NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/28.2.13676358}"
NDK_BIN="$NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin"
if [ -x "$NDK_BIN/clang" ]; then
  CC_BIN="${CC_aarch64_unknown_linux_musl:-$NDK_BIN/clang}"
  AR_BIN="${AR_aarch64_unknown_linux_musl:-$NDK_BIN/llvm-ar}"
else
  CC_BIN="${CC_aarch64_unknown_linux_musl:-$(command -v clang || command -v clang-18 || true)}"
  AR_BIN="${AR_aarch64_unknown_linux_musl:-$(command -v llvm-ar || command -v llvm-ar-18 || command -v ar || true)}"
fi
if [ -z "$CC_BIN" ] || [ ! -x "$CC_BIN" ]; then
  echo "build-stage3-e2e: clang not found (install Android NDK or clang-18)" >&2
  exit 1
fi

MUSL="${MUSL_SYSROOT:-}"
if [ -z "$MUSL" ]; then
  for c in "$VIOLET"/build/cas/musl/*/sysroot \
           "$VIOLET"/build/open-toolchain/aarch64/sysroot \
           "$ROOT"/../indigo-agent-b/musl-sysroot \
           "$ROOT"/../violetos-indigo-base/build/cas/musl/*/sysroot; do
    if [ -d "$c/include" ] && [ -f "$c/lib/libc.a" ]; then MUSL="$c"; break; fi
  done
fi
if [ -z "$MUSL" ]; then
  echo "build-stage3-e2e: no musl sysroot found (set MUSL_SYSROOT; build VioletOS first)" >&2
  exit 1
fi

mkdir -p "$ROOT/build"
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=2 -C panic=abort \
  -C relocation-model=pic -C codegen-units=1 --target aarch64-unknown-linux-musl \
  -C target-cpu=cortex-a53 -C target-feature=-outline-atomics \
  "$VIOLET/tools/relro_seal.rs" -o "$ROOT/build/relro-seal.o"

export CC_aarch64_unknown_linux_musl="$CC_BIN"
export AR_aarch64_unknown_linux_musl="$AR_BIN"
export CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl --sysroot=$MUSL -isystem $MUSL/include -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$LLD"
export RUSTFLAGS="-C linker-flavor=ld.lld -C target-cpu=cortex-a53 -C target-feature=-outline-atomics -C relocation-model=pic -C link-self-contained=no -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-static -C link-arg=-z -C link-arg=text -C link-arg=-z -C link-arg=relro -C link-arg=$CRT/rcrt1.o -C link-arg=$CRT/crti.o -C link-arg=$CRT/crtbeginS.o -C link-arg=-L$CRT -C link-arg=$ROOT/build/relro-seal.o -C link-arg=$CRT/crtendS.o -C link-arg=$CRT/crtn.o -C link-arg=-T$VIOLET/tools/no-unwind.ld"

cd "$ROOT"
cargo build --release --locked --target aarch64-unknown-linux-musl \
  --bin indigo-core --bin indigo-net \
  --features indigo-net/violetos-standin,indigo-core/e2e-proof,indigo-net/cp3-proof,indigo-net/e2e-proof,indigo-core/test-homeserver,indigo-net/test-homeserver

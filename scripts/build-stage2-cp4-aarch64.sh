#!/usr/bin/env bash
# Build the Stage 2 Checkpoint 4 (cp4-proof) indigo-core and indigo-net static
# aarch64-unknown-linux-musl PIEs: password/token login and encrypted session
# restore through indigo-net against the local throwaway test homeserver
# (cp4-proof core, cp3-proof+cp4-proof net, test-homeserver, QEMU-only violetos-standin).
# No UI, no offline queue in CP4.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/../violetos-indigo-base}"
NDK_BIN="${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/28.2.13676358}/toolchains/llvm/prebuilt/darwin-x86_64/bin"
SYS="$(rustc --print sysroot)"
CRT="$SYS/lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained"
LLD="$SYS/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
mkdir -p "$ROOT/build"
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=2 -C panic=abort \
  -C relocation-model=pic -C codegen-units=1 --target aarch64-unknown-linux-musl \
  -C target-cpu=cortex-a53 -C target-feature=-outline-atomics \
  "$VIOLET/tools/relro_seal.rs" -o "$ROOT/build/relro-seal.o"
export CC_aarch64_unknown_linux_musl="$NDK_BIN/clang"
export AR_aarch64_unknown_linux_musl="$NDK_BIN/llvm-ar"
# Bundled SQLite C sources need musl headers: point CFLAGS at the VioletOS
# musl 1.2.5 sysroot (read-only copy under build/cas or the agent-b copy).
MUSL="${MUSL_SYSROOT:-}"
if [ -z "$MUSL" ]; then
  for c in "$VIOLET"/build/cas/musl/*/sysroot "$ROOT/../indigo-agent-b/musl-sysroot" "$ROOT/../violetos-indigo-base"/build/cas/musl/*/sysroot; do
    if [ -d "$c/include" ] && [ -f "$c/lib/libc.a" ]; then MUSL="$c"; break; fi
  done
fi
if [ -z "$MUSL" ]; then echo "no musl sysroot found (set MUSL_SYSROOT)" >&2; exit 1; fi
export CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl --sysroot=$MUSL -isystem $MUSL/include -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$LLD"
export RUSTFLAGS="-C linker-flavor=ld.lld -C target-cpu=cortex-a53 -C target-feature=-outline-atomics -C relocation-model=pic -C link-self-contained=no -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-static -C link-arg=-z -C link-arg=text -C link-arg=-z -C link-arg=relro -C link-arg=$CRT/rcrt1.o -C link-arg=$CRT/crti.o -C link-arg=$CRT/crtbeginS.o -C link-arg=-L$CRT -C link-arg=$ROOT/build/relro-seal.o -C link-arg=$CRT/crtendS.o -C link-arg=$CRT/crtn.o -C link-arg=-T$VIOLET/tools/no-unwind.ld"
cd "$ROOT"
# QEMU-only `violetos-standin` is required by the QEMU relay; cp3-proof selects
# the login/session-restore probe; test-homeserver enables the throwaway
# /etc/indigo/test-config.json + test CA path (never enabled in release).
cargo build --release --locked --target aarch64-unknown-linux-musl \
  --bin indigo-core --bin indigo-net \
  --features indigo-net/violetos-standin,indigo-core/cp4-proof,indigo-net/cp3-proof,indigo-net/cp4-proof,indigo-core/test-homeserver,indigo-net/test-homeserver

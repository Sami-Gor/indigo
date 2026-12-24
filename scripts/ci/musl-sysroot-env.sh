#!/usr/bin/env bash
# VioletOS musl sysroot exports shared by every Indigo build path.
#
# Since Stage 2 CP2, bundled SQLite (libsqlite3-sys, feature "bundled") is
# unconditional, and blake3 also compiles C. Both need musl headers when
# targeting aarch64-unknown-linux-musl:
#   - on macOS, without --sysroot clang falls back to the macOS SDK headers
#     and blake3_neon.c fails ("Unsupported architecture" in sys/cdefs.h);
#   - in the Linux container, sqlite3.c compiled without musl headers
#     references *64 symbols (open64, stat64, ...) that musl does not export,
#     and the link fails.
#
# This file is meant to be SOURCED, not executed:
#   - scripts/ci/build-stage1-reproducible.sh sources it (macOS and container);
#   - on the macOS host, before a plain cargo invocation:
#       source scripts/ci/musl-sysroot-env.sh
#       cargo build --release --locked --target aarch64-unknown-linux-musl ...
#
# Sysroot pin: VioletOS musl CAS entry 515613f01a3ec66b
#   $HOME/violetos-agent-d/build/cas/musl/515613f01a3ec66b/sysroot
#   identical copy: $HOME/indigo-agent-b/musl-sysroot
#   in the container image: /opt/musl-sysroot (named build context
#   "musl-sysroot", hash-checked in the Dockerfile).
# The sysroot is verified by a tree hash: SHA-256 over the sorted
# "<sha256>  <path>" lines of every regular file in it.
#
# Optional inputs: MUSL_SYSROOT (explicit sysroot path), VIOLETOS_DIR,
# INDIGO_MUSL_ROOT (directory whose parent holds the sibling VioletOS / agent-b
# checkouts; default: the parent of this script's scripts/ci directory).

_indigo_musl_sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

indigo_musl_sysroot_tree_sha256() {
  ( cd "$1" && find . -type f | LC_ALL=C sort | while IFS= read -r f; do
      printf '%s  %s\n' "$(_indigo_musl_sha256_of "$f")" "$f"
    done ) | _indigo_musl_sha256_of /dev/stdin
}

INDIGO_MUSL_SYSROOT_ID=515613f01a3ec66b
INDIGO_MUSL_SYSROOT_TREE_SHA256=24d0caf051a0615f0938866a2dc816babf0816aef6198f75205295968dafcbe0
INDIGO_MUSL_LIBC_SHA256=4ec14de617a569ebc6a9c3865bc5514c88ccc86b1e2238fb4db45960fd2db8a8

_indigo_musl_here="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd -P)"
# When installed at <workspace>/scripts/ci/, the workspace is two levels up;
# otherwise (e.g. a scratch copy) use the script directory itself.
_indigo_musl_base="$(basename "$_indigo_musl_here")"
_indigo_musl_parent="$(dirname "$_indigo_musl_here")"
_indigo_musl_pbase="$(basename "$_indigo_musl_parent")"
if [ "$_indigo_musl_base" = ci ] && [ "$_indigo_musl_pbase" = scripts ]; then
  _indigo_musl_ws="$(dirname "$_indigo_musl_parent")"
else
  _indigo_musl_ws="$_indigo_musl_here"
fi
_indigo_musl_root="${INDIGO_MUSL_ROOT:-$_indigo_musl_ws}"

_indigo_musl_found=""
if [ -n "${MUSL_SYSROOT:-}" ]; then
  _indigo_musl_found="$MUSL_SYSROOT"
else
  for _c in \
    /opt/musl-sysroot \
    "${VIOLETOS_DIR:-/nonexistent}/build/cas/musl/$INDIGO_MUSL_SYSROOT_ID/sysroot" \
    "$_indigo_musl_root/../violetos-agent-d/build/cas/musl/$INDIGO_MUSL_SYSROOT_ID/sysroot" \
    "$_indigo_musl_root/../indigo-agent-b/musl-sysroot" \
    "$_indigo_musl_root/../violetos-indigo-base/build/cas/musl/$INDIGO_MUSL_SYSROOT_ID/sysroot" \
    "${ROOT:-/nonexistent}/../violetos-agent-d/build/cas/musl/$INDIGO_MUSL_SYSROOT_ID/sysroot" \
    "$HOME/violetos-agent-d/build/cas/musl/$INDIGO_MUSL_SYSROOT_ID/sysroot" \
    "$HOME/indigo-agent-b/musl-sysroot"; do
    if [ -d "$_c/include" ] && [ -f "$_c/lib/libc.a" ]; then
      _indigo_musl_found="$(cd "$_c" && pwd -P)"
      break
    fi
  done
fi

if [ -z "$_indigo_musl_found" ] || [ ! -d "$_indigo_musl_found/include" ] || [ ! -f "$_indigo_musl_found/lib/libc.a" ]; then
  echo "musl sysroot not found (set MUSL_SYSROOT to the VioletOS musl $INDIGO_MUSL_SYSROOT_ID sysroot)" >&2
  return 1 2>/dev/null || exit 1
fi
export MUSL_SYSROOT="$_indigo_musl_found"

_indigo_musl_libc="$(_indigo_musl_sha256_of "$MUSL_SYSROOT/lib/libc.a")"
_indigo_musl_tree="$(indigo_musl_sysroot_tree_sha256 "$MUSL_SYSROOT")"
if [ "$_indigo_musl_libc" != "$INDIGO_MUSL_LIBC_SHA256" ] || [ "$_indigo_musl_tree" != "$INDIGO_MUSL_SYSROOT_TREE_SHA256" ]; then
  echo "musl sysroot pin mismatch at $MUSL_SYSROOT:" >&2
  echo "  libc.a got $_indigo_musl_libc want $INDIGO_MUSL_LIBC_SHA256" >&2
  echo "  tree   got $_indigo_musl_tree want $INDIGO_MUSL_SYSROOT_TREE_SHA256" >&2
  return 1 2>/dev/null || exit 1
fi

# Same C compiler/archiver defaults as the reproducible wrapper, so a plain
# cargo build on macOS does not look for aarch64-linux-musl-gcc.
case "$(uname -s)" in
  Darwin)
    _indigo_musl_clang="${CLANG_18:-/opt/homebrew/opt/llvm@18/bin/clang}"
    _indigo_musl_ar="${LLVM_AR_18:-/opt/homebrew/opt/llvm@18/bin/llvm-ar}"
    ;;
  *)
    _indigo_musl_clang="${CLANG_18:-/opt/llvm-18.1.8/bin/clang}"
    _indigo_musl_ar="${LLVM_AR_18:-/opt/llvm-18.1.8/bin/llvm-ar}"
    ;;
esac
if [ -z "${CC_aarch64_unknown_linux_musl:-}" ] && [ -x "$_indigo_musl_clang" ]; then
  export CC_aarch64_unknown_linux_musl="$_indigo_musl_clang"
fi
if [ -z "${AR_aarch64_unknown_linux_musl:-}" ] && [ -x "$_indigo_musl_ar" ]; then
  export AR_aarch64_unknown_linux_musl="$_indigo_musl_ar"
fi

# C flags for a plain cargo build (no path remaps; the reproducible wrapper
# builds its own CFLAGS string with remaps and these same sysroot flags).
export INDIGO_MUSL_SYSROOT_CFLAGS="--sysroot=$MUSL_SYSROOT -isystem $MUSL_SYSROOT/include"
if [ -z "${CFLAGS_aarch64_unknown_linux_musl:-}" ]; then
  export CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl $INDIGO_MUSL_SYSROOT_CFLAGS -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics"
fi

# Plain cargo on macOS links aarch64-unknown-linux-musl with the host cc
# (Apple ld), which rejects GNU ld options. Point the musl target at the
# toolchain's rust-lld instead. Target-scoped variables only, so host builds
# (cargo test) are unaffected. The reproducible wrapper unsets the
# target RUSTFLAGS again because it supplies its own linker flags.
# DYLD_LIBRARY_PATH is deliberately not exported here: it would make the
# Homebrew clang load the Rust toolchain's libLLVM and abort.
if [ -z "${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-}" ]; then
  _indigo_musl_sys="$(rustc --print sysroot 2>/dev/null || true)"
  _indigo_musl_host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
  _indigo_musl_lld="$_indigo_musl_sys/lib/rustlib/$_indigo_musl_host/bin/rust-lld"
  if [ -n "$_indigo_musl_sys" ] && [ -x "$_indigo_musl_lld" ]; then
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$_indigo_musl_lld"
    if [ -z "${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS:-}" ]; then
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld"
    fi
  fi
  unset _indigo_musl_sys _indigo_musl_host _indigo_musl_lld
fi

unset -f _indigo_musl_sha256_of
unset _c _indigo_musl_found _indigo_musl_here _indigo_musl_base _indigo_musl_parent _indigo_musl_pbase _indigo_musl_ws _indigo_musl_root _indigo_musl_libc _indigo_musl_tree _indigo_musl_clang _indigo_musl_ar

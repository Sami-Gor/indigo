#!/usr/bin/env bash
# RUSTC_WRAPPER for the reproducible Stage 1 build (scripts/ci/build-stage1-reproducible.sh).
#
# Two cross-host sources of non-determinism are neutralised here:
#
# 1. Host-specific link args and --remap-path-prefix flags contain macOS vs
#    Linux absolute paths (workspace, $CARGO_HOME, rustc sysroot, VioletOS).
#    They are injected at rustc invocation time instead of via RUSTFLAGS so
#    the cargo-level flag string stays identical across hosts.
#
# 2. Cargo's own `-C metadata=<hash>` (crate disambiguator) differs across
#    hosts because Cargo hashes the rustc host/toolchain identity into it
#    (rlib filenames and rustc symbol crate disambiguators differ). Symbol
#    names feed LTO/link ordering, which changes indigo-net's layout and even
#    which panic-location strings survive. We replace Cargo's metadata hash
#    with a deterministic hash of host-independent crate attributes (crate
#    name, crate type, edition, opt-level, package version, --cfg features),
#    identical on macOS and Linux. Cargo still controls output filenames via
#    `-C extra-filename`.
#
# Cargo calls: <wrapper> <rustc> <args...>
set -euo pipefail

RUSTC_BIN="${1:?missing rustc path}"
shift

# Only rewrite/inject for the aarch64-unknown-linux-musl target (never for
# host build scripts / proc macros).
target=""
prev=""
for a in "$@"; do
  case "$a" in
    --target=*) target="${a#--target=}" ;;
    *) [ "$prev" = "--target" ] && target="$a" ;;
  esac
  prev="$a"
done

if [ "$target" != "aarch64-unknown-linux-musl" ]; then
  exec "$RUSTC_BIN" "$@"
fi

: "${INDIGO_REPRO_ROOT:?}" "${INDIGO_REPRO_VIOLET:?}" "${INDIGO_REPRO_SYS:?}"
: "${INDIGO_REPRO_CARGO_HOME:?}" "${INDIGO_REPRO_CRT:?}"

# On macOS the rustup rust-lld is dynamically linked against the toolchain's
# libLLVM.dylib, which is not on its default @rpath; make it resolvable for
# rustc's linker child only (this wrapper's children, not ring's clang).
if [ "$(uname -s)" = Darwin ]; then
  export DYLD_LIBRARY_PATH="$INDIGO_REPRO_SYS/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
fi

args=("$@")
out=()
crate_name=""
crate_type=""
edition=""
optlevel=""
cfgs=()
i=0
n=${#args[@]}
while (( i < n )); do
  a="${args[$i]}"
  case "$a" in
    --crate-name)
      crate_name="${args[$((i+1))]:-}"
      out+=("$a" "${args[$((i+1))]:-}")
      i=$((i+2)); continue ;;
    --crate-type)
      crate_type="${args[$((i+1))]:-}"
      out+=("$a" "${args[$((i+1))]:-}")
      i=$((i+2)); continue ;;
    --edition=*)
      edition="${a#--edition=}" ;;
    --cfg)
      cfgs+=("${args[$((i+1))]:-}")
      out+=("$a" "${args[$((i+1))]:-}")
      i=$((i+2)); continue ;;
    -C)
      opt="${args[$((i+1))]:-}"
      case "$opt" in
        metadata=*)
          out+=("$a" "metadata=__REPRO_METADATA__")
          i=$((i+2)); continue ;;
        opt-level=*)
          optlevel="$opt" ;;
      esac
      out+=("$a" "$opt")
      i=$((i+2)); continue ;;
  esac
  out+=("$a")
  i=$((i+1))
done

cfg_sorted=""
if [ "${#cfgs[@]}" -gt 0 ]; then
  cfg_sorted="$(printf '%s\n' "${cfgs[@]}" | LC_ALL=C sort | tr '\n' ' ')"
fi
meta_input="name=$crate_name|type=$crate_type|edition=$edition|$optlevel|version=${CARGO_PKG_VERSION:-}|cfgs=$cfg_sorted"
if command -v sha256sum >/dev/null 2>&1; then
  meta="$(printf '%s' "$meta_input" | sha256sum | cut -c1-16)"
else
  meta="$(printf '%s' "$meta_input" | shasum -a 256 | cut -c1-16)"
fi

extra=(
  "--remap-path-prefix=$INDIGO_REPRO_CARGO_HOME=/cargo"
  "--remap-path-prefix=$INDIGO_REPRO_ROOT=/indigo"
  "--remap-path-prefix=$INDIGO_REPRO_VIOLET=/violetos"
  "--remap-path-prefix=$INDIGO_REPRO_SYS=/rust"
  "-C" "link-arg=-pie"
  "-C" "link-arg=--no-dynamic-linker"
  "-C" "link-arg=-static"
  "-C" "link-arg=-z" "-C" "link-arg=text"
  "-C" "link-arg=-z" "-C" "link-arg=relro"
  "-C" "link-arg=$INDIGO_REPRO_CRT/rcrt1.o"
  "-C" "link-arg=$INDIGO_REPRO_CRT/crti.o"
  "-C" "link-arg=$INDIGO_REPRO_CRT/crtbeginS.o"
  "-C" "link-arg=-L$INDIGO_REPRO_CRT"
  "-C" "link-arg=$INDIGO_REPRO_ROOT/build/relro-seal.o"
  "-C" "link-arg=$INDIGO_REPRO_CRT/crtendS.o"
  "-C" "link-arg=$INDIGO_REPRO_CRT/crtn.o"
  "-C" "link-arg=-T$INDIGO_REPRO_VIOLET/tools/no-unwind.ld"
)

final=()
for a in "${out[@]}"; do
  if [ "$a" = "metadata=__REPRO_METADATA__" ]; then
    final+=("metadata=$meta")
  else
    final+=("$a")
  fi
done

exec "$RUSTC_BIN" "${final[@]}" "${extra[@]}"

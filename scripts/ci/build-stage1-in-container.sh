#!/usr/bin/env bash
# Build the Stage 1 indigo-core and indigo-net static aarch64-unknown-linux-musl
# PIEs inside the Linux build container (Dockerfile).
#
# This delegates to scripts/ci/build-stage1-reproducible.sh, the same wrapper
# the macOS build uses, so both hosts share one set of rustc/linker flags,
# LLVM/clang 18.1.8 C compiler pin, path remaps, SOURCE_DATE_EPOCH and final
# .comment normalisation. scripts/build-stage1-aarch64.sh is left untouched
# (owned by another agent).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export VIOLETOS_DIR="${VIOLETOS_DIR:-/opt/violetos}"
exec bash "$ROOT/scripts/ci/build-stage1-reproducible.sh" "$@"

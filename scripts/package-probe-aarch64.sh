#!/usr/bin/env bash
# Package the indigo-probe ELF and its manifest into the AArch64 image.
# Note: VioletOS's make test-open is AArch32-only and does not build this
# AArch64 image; this script uses make qemu-image's AArch64 stack.py instead.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/violetos}"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/indigo-probe" "$ROOT/initfs-extra/apps/indigo-probe"
cd "$VIOLET"
VIOLET_INITFS_EXTRA="$ROOT/initfs-extra" \
VIOLET_OPEN_EXTRA_APPS="$ROOT/probe-apps" \
  make qemu-image

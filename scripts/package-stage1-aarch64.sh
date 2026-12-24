#!/usr/bin/env bash
# Package indigo-core + indigo-net ELFs and manifests into the AArch64 image
# built from the combined VioletOS worktree. Applies the local test-only Home
# visibility patch if it is not applied yet.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/../violetos-indigo-base}"
mkdir -p "$ROOT/initfs-extra-stage1/apps"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/indigo-core" "$ROOT/initfs-extra-stage1/apps/indigo-core"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/indigo-net" "$ROOT/initfs-extra-stage1/apps/indigo-net"
cd "$VIOLET"
if ! grep -q '"indigo-core"' apps/open/home/src/edit.rs; then
  git apply "$ROOT/patches/violetos-test-stage1.patch"
fi
VIOLET_INITFS_EXTRA="$ROOT/initfs-extra-stage1" \
VIOLET_OPEN_EXTRA_APPS="$ROOT/stage1-apps" \
  make qemu-image

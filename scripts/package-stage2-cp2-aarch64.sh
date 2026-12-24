#!/usr/bin/env bash
# Package indigo-core + indigo-net CP2 ELFs into the AArch64 image built from
# the VioletOS worktree, plus a throwaway test-only unlock passphrase at
# /etc/indigo/cp2-unlock (generated under ignored build/cp2, never committed).
# Applies the documented local test-only Home visibility patch if not applied.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/../violetos-indigo-base}"
OUT="$ROOT/build/cp2"
mkdir -p "$OUT/initfs-extra/apps" "$OUT/initfs-extra/etc/indigo"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/indigo-core" "$OUT/initfs-extra/apps/indigo-core"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/indigo-net" "$OUT/initfs-extra/apps/indigo-net"
if [ ! -s "$OUT/unlock.txt" ]; then
  (umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$OUT/unlock.txt")
  chmod 600 "$OUT/unlock.txt"
fi
cp "$OUT/unlock.txt" "$OUT/initfs-extra/etc/indigo/cp2-unlock"
cd "$VIOLET"
if ! grep -q '"indigo-core"' apps/open/home/src/edit.rs; then
  git apply "$ROOT/patches/violetos-test-stage1.patch"
fi
VIOLET_INITFS_EXTRA="$OUT/initfs-extra" \
VIOLET_OPEN_EXTRA_APPS="$ROOT/stage1-apps" \
  make qemu-image

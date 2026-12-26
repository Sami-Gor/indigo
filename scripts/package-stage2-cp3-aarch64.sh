#!/usr/bin/env bash
# Package indigo-core + indigo-net CP3 ELFs into the AArch64 image built from
# the VioletOS worktree, together with the throwaway test-homeserver config
# (build/tmp/test-homeserver/initfs-extra/etc/indigo/test-config.json injected
# from ignored state) and the local test CA (VIOLET_SSL_CERTS). Applies the
# documented local test-only Home visibility patch if not applied.
#
# Requires a state dir produced by:
#   cargo xtask homeserver start ... ; cargo xtask homeserver test-config
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/../violetos-indigo-base}"
STATE="${TEST_HOMESERVER_STATE:-$ROOT/build/tmp/test-homeserver}"
OUT="$ROOT/build/cp3"
mkdir -p "$OUT/initfs-extra/apps" "$OUT/initfs-extra/etc/indigo"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/indigo-core" "$OUT/initfs-extra/apps/indigo-core"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/indigo-net" "$OUT/initfs-extra/apps/indigo-net"
if [ ! -s "$STATE/test-config.json" ]; then
  echo "missing $STATE/test-config.json; run cargo xtask homeserver start and cargo xtask homeserver test-config first" >&2
  exit 1
fi
if [ ! -s "$STATE/ca.pem" ]; then
  echo "missing $STATE/ca.pem (test CA); run cargo xtask homeserver start first" >&2
  exit 1
fi
cp "$STATE/test-config.json" "$OUT/initfs-extra/etc/indigo/test-config.json"
chmod 600 "$OUT/initfs-extra/etc/indigo/test-config.json"
cd "$VIOLET"
if ! grep -q '"indigo-core"' apps/open/home/src/edit.rs; then
  git apply "$ROOT/patches/violetos-test-stage1.patch"
fi
VIOLET_INITFS_EXTRA="$OUT/initfs-extra" \
VIOLET_OPEN_EXTRA_APPS="$ROOT/stage1-apps" \
VIOLET_SSL_CERTS="$STATE/ca.pem" \
  make qemu-image

#!/usr/bin/env bash
# Package the Stage 3 E2E journey apps into the VioletOS AArch64 QEMU image,
# together with the throwaway test-homeserver config
# (build/tmp/test-homeserver/initfs-extra/etc/indigo/test-config.json injected
# from ignored state) and the local test CA (VIOLET_SSL_CERTS). Applies the
# documented local test-only Home visibility patch if not applied.
#
# Requires a state dir produced by:
#   cargo xtask homeserver start ... ; cargo xtask homeserver test-config
# and the binaries produced by scripts/build-stage3-e2e-aarch64.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/../violetos-indigo-base}"
STATE="${TEST_HOMESERVER_STATE:-$ROOT/build/tmp/test-homeserver}"
OUT="$ROOT/build/e2e-image"
BIN="$ROOT/target/aarch64-unknown-linux-musl/release"

[ -x "$BIN/indigo-core" ] || { echo "missing $BIN/indigo-core; run scripts/build-stage3-e2e-aarch64.sh" >&2; exit 1; }
[ -x "$BIN/indigo-net" ] || { echo "missing $BIN/indigo-net; run scripts/build-stage3-e2e-aarch64.sh" >&2; exit 1; }
[ -s "$STATE/test-config.json" ] || {
  echo "missing $STATE/test-config.json; run cargo xtask homeserver start and cargo xtask homeserver test-config" >&2
  exit 1
}
[ -s "$STATE/ca.pem" ] || { echo "missing $STATE/ca.pem (test CA); run cargo xtask homeserver start" >&2; exit 1; }
STATE="$(cd "$STATE" && pwd)"

rm -rf "$OUT"
mkdir -p "$OUT/initfs-extra/apps" "$OUT/initfs-extra/etc/indigo"
cp "$BIN/indigo-core" "$OUT/initfs-extra/apps/indigo-core"
cp "$BIN/indigo-net" "$OUT/initfs-extra/apps/indigo-net"
cp "$STATE/test-config.json" "$OUT/initfs-extra/etc/indigo/test-config.json"
chmod 600 "$OUT/initfs-extra/etc/indigo/test-config.json"

cd "$VIOLET"
if ! grep -q '"indigo-core"' apps/open/home/src/edit.rs 2>/dev/null; then
  git apply "$ROOT/patches/violetos-test-stage1.patch"
fi

# VioletOS builds with its pinned 1.91.1 toolchain; Indigo itself uses the
# rust-toolchain.toml pin.
VMAKE_PATH="$PATH"
for d in "$HOME"/.rustup/toolchains/1.91.1-*/bin; do
  if [ -x "$d/rustc" ]; then
    VMAKE_PATH="$d:$VMAKE_PATH"
    break
  fi
done

VIOLET_INITFS_EXTRA="$OUT/initfs-extra" \
VIOLET_OPEN_EXTRA_APPS="$ROOT/stage1-apps" \
VIOLET_SSL_CERTS="$STATE/ca.pem" \
env PATH="$VMAKE_PATH" \
  make qemu-image

IMAGE_DIR="${INDIGO_IMAGE_DIR:-$(pwd)/build/sel4/qemu-aarch64}"
python3 "$ROOT/tools/image_provenance.py" write \
  --kind stage3-e2e --repo "$ROOT" --violet "$(pwd)" --state "$STATE" --image "$IMAGE_DIR"

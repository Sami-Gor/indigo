#!/usr/bin/env bash
# Package the live-IPC two-process QEMU image:
#   /apps/indigo-core      <- target/.../release/indigo-core-live
#   /apps/indigo-ui        <- target/.../release/indigo-ui-live
#   /apps/indigo-net       <- target/.../release/indigo-net (manifest peer)
# with the staged live manifests in stage3-live-apps/ (indigo-core:
# ipc connect indigo-net + ipc accept indigo-ui; indigo-ui: caps empty +
# ipc connect indigo-core) and the unchanged stage1 indigo-net manifest.
# Applies the documented local test-only Home visibility patch if not applied.
# Existing Stage 1/CP/Stage 3 E2E/3C fixture manifests are not modified.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VIOLET="${VIOLETOS_DIR:-$ROOT/../violetos-indigo-base}"
OUT="$ROOT/build/live-ipc-image"
BIN="$ROOT/target/aarch64-unknown-linux-musl/release"

[ -x "$BIN/indigo-core-live" ] || { echo "missing $BIN/indigo-core-live; run scripts/build-stage3-live-ipc-aarch64.sh" >&2; exit 1; }
[ -x "$BIN/indigo-ui-live" ] || { echo "missing $BIN/indigo-ui-live; run scripts/build-stage3-live-ipc-aarch64.sh" >&2; exit 1; }
[ -x "$BIN/indigo-net" ] || { echo "missing $BIN/indigo-net; run scripts/build-stage3-live-ipc-aarch64.sh" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/initfs-extra/apps" \
  "$OUT/extra-apps/indigo-core" "$OUT/extra-apps/indigo-ui" "$OUT/extra-apps/indigo-net"
cp "$BIN/indigo-core-live" "$OUT/initfs-extra/apps/indigo-core"
cp "$BIN/indigo-ui-live" "$OUT/initfs-extra/apps/indigo-ui"
cp "$BIN/indigo-net" "$OUT/initfs-extra/apps/indigo-net"
cp "$ROOT/stage3-live-apps/indigo-core/app.txt" "$ROOT/stage3-live-apps/indigo-core/manifest.txt" \
  "$OUT/extra-apps/indigo-core/"
cp "$ROOT/stage3-live-apps/indigo-ui/app.txt" "$ROOT/stage3-live-apps/indigo-ui/manifest.txt" \
  "$OUT/extra-apps/indigo-ui/"
cp "$ROOT/stage1-apps/indigo-net/app.txt" "$ROOT/stage1-apps/indigo-net/manifest.txt" \
  "$OUT/extra-apps/indigo-net/"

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
VIOLET_OPEN_EXTRA_APPS="$OUT/extra-apps" \
env PATH="$VMAKE_PATH" \
  make qemu-image

IMAGE_DIR="${INDIGO_IMAGE_DIR:-$(pwd)/build/sel4/qemu-aarch64}"
python3 "$ROOT/tools/image_provenance.py" write \
  --kind stage3-live-ipc --repo "$ROOT" --violet "$(pwd)" --image "$IMAGE_DIR"

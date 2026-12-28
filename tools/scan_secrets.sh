#!/usr/bin/env bash
set -euo pipefail

mode="${1:-history}"
# gitleaks v8.28.0, pinned to its immutable multi-arch index digest.
image="ghcr.io/gitleaks/gitleaks:v8.28.0@sha256:cdbb7c955abce02001a9f6c9f602fb195b7fadc1e812065883f695d1eeaba854"

case "$mode" in
  history)
    docker run --rm -v "$PWD:/repo" "$image" detect \
      --source=/repo \
      --config=/repo/.gitleaks.toml \
      --redact --verbose --exit-code=1
    ;;
  tree)
    # Scan only git-tracked files: snapshot their current working-tree
    # contents into a temporary directory so ignored paths (target/, build/,
    # logs) are never scanned. The snapshot is cleaned up on exit.
    mkdir -p "$PWD/build/tmp"
    tmp="$(mktemp -d "$PWD/build/tmp/scan-secrets-tree.XXXXXX")"
    trap 'rm -rf "$tmp"' EXIT
    while IFS= read -r -d '' f; do
      [ -f "$f" ] || continue
      mkdir -p "$tmp/$(dirname "$f")"
      cp -p "$f" "$tmp/$f"
    done < <(git ls-files -z)
    docker run --rm -v "$tmp:/repo" -w /repo "$image" detect \
      --source=. \
      --config=/repo/.gitleaks.toml \
      --gitleaks-ignore-path=/repo/.gitleaksignore \
      --no-git --redact --verbose --exit-code=1
    ;;
  *)
    echo "usage: $0 [history|tree]" >&2
    exit 2
    ;;
esac

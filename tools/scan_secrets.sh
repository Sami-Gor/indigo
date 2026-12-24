#!/usr/bin/env bash
set -euo pipefail

mode="${1:-history}"
image="ghcr.io/gitleaks/gitleaks:v8.28.0"

case "$mode" in
  history)
    docker run --rm -v "$PWD:/repo" "$image" detect \
      --source=/repo \
      --config=/repo/.gitleaks.toml \
      --redact --verbose --exit-code=1
    ;;
  tree)
    docker run --rm -v "$PWD:/repo" "$image" detect \
      --source=/repo \
      --config=/repo/.gitleaks.toml \
      --no-git --redact --verbose --exit-code=1
    ;;
  *)
    echo "usage: $0 [history|tree]" >&2
    exit 2
    ;;
esac

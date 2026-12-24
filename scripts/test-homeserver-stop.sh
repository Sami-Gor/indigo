#!/usr/bin/env bash
# Stop the throwaway test homeserver and its TLS proxy started by
# scripts/test-homeserver-start.sh. With --purge, delete the state directory
# (ephemeral credentials, database, certificates, logs); only paths under the
# repo's ignored build/ directory can be removed.
#
#   ./scripts/test-homeserver-stop.sh [--state-dir build/tmp/test-homeserver] [--purge]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATE_DIR="$ROOT/build/tmp/test-homeserver"
PURGE=0
PYTHON="python3"

while [ $# -gt 0 ]; do
  case "$1" in
    --state-dir) STATE_DIR="${2:-}"; shift 2 ;;
    --purge) PURGE=1; shift ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "test-homeserver-stop: unknown argument: $1" >&2; exit 2 ;;
  esac
done

STATE_DIR="$("$PYTHON" - "$ROOT" "$STATE_DIR" <<'PY'
import os, sys
root = os.path.realpath(sys.argv[1])
target = os.path.realpath(sys.argv[2])
build = os.path.join(root, "build")
if target == build or not target.startswith(build + os.sep):
    print("test-homeserver-stop: state dir must be under %s" % build, file=sys.stderr)
    sys.exit(2)
print(target)
PY
)"

if [ ! -d "$STATE_DIR" ]; then
  echo "homeserver: no state directory at $STATE_DIR"
  exit 0
fi

stop_pidfile() {
  pidfile="$1"
  [ -f "$pidfile" ] || return 0
  pid="$(cat "$pidfile" 2>/dev/null || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    n=0
    while [ "$n" -lt 50 ] && kill -0 "$pid" 2>/dev/null; do
      sleep 0.2
      n=$((n + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$pidfile"
}

# Stop the proxy first, then the homeserver.
stop_pidfile "$STATE_DIR/tls-proxy.pid"
if [ -f "$STATE_DIR/docker.name" ]; then
  cname="$(cat "$STATE_DIR/docker.name" 2>/dev/null || true)"
  if [ -n "$cname" ] && command -v docker >/dev/null 2>&1; then
    docker stop -t 10 "$cname" >/dev/null 2>&1 || true
  fi
  rm -f "$STATE_DIR/docker.name"
fi
stop_pidfile "$STATE_DIR/server.pid"
stop_pidfile "$STATE_DIR/synapse.pid"
stop_pidfile "$STATE_DIR/conduit.pid"

echo "homeserver: stopped ($STATE_DIR)"
if [ "$PURGE" = 1 ]; then
  rm -rf -- "$STATE_DIR"
  echo "homeserver: purged ($STATE_DIR)"
fi

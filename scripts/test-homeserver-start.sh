#!/usr/bin/env bash
# Start a throwaway Synapse or Conduit test homeserver plus a TLS proxy for
# Indigo/VioletOS QEMU tests. All state (random credentials, config secrets,
# local CA and server certificate, database, logs) goes under an ignored
# build/ path, mode 0700/0600. Secrets are generated fresh per run and are
# never printed: never commit the state directory, never paste its contents.
#
#   ./scripts/test-homeserver-start.sh [--implementation synapse|conduit] \
#       [--name indigo-hs.test] [--http-port 8008] [--tls-port 8448] \
#       [--state-dir build/tmp/test-homeserver] [--force] [--prepare-only]
#
# Synapse: set SYNAPSE_BIN to an existing synapse_homeserver binary; set
# TEST_HOMESERVER_DOCKER=1 to run a container image (default
# ghcr.io/element-hq/synapse:latest, override with TEST_HOMESERVER_DOCKER_IMAGE;
# the state dir is bind-mounted at the same absolute path); or set
# TEST_HOMESERVER_INSTALL=1 to create a venv under the state dir and install
# matrix-synapse (TEST_HOMESERVER_SYNAPSE_SPEC may pin a version, e.g.
# matrix-synapse==1.141.0).
# Conduit: set CONDUIT_BIN (or have `conduit`/`conduwuit` on PATH).
# Python: scripts run with PYTHON (default: first python3/python3.1x whose
# ssl module links OpenSSL 3+, falling back to python3) so the TLS proxy can
# negotiate TLS 1.3; override with TEST_HOMESERVER_PYTHON=/path/to/python3.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Prefer a Python linked against OpenSSL 3+ so the TLS terminator and checks
# can negotiate TLS 1.3 (macOS system python3 uses LibreSSL, TLS 1.2 only).
pick_python() {
  if [ -n "${TEST_HOMESERVER_PYTHON:-}" ] && [ -x "${TEST_HOMESERVER_PYTHON}" ]; then
    PYTHON="${TEST_HOMESERVER_PYTHON}"
    return 0
  fi
  for cand in python3.13 python3.12 python3.11 python3; do
    if p="$(command -v "$cand" 2>/dev/null)" && "$p" - <<'PYCHK' >/dev/null 2>&1
import ssl, sys
v = ssl.OPENSSL_VERSION
sys.exit(0 if v.startswith("OpenSSL 3") or v.startswith("OpenSSL 4") else 1)
PYCHK
    then
      PYTHON="$p"
      return 0
    fi
  done
  PYTHON="python3"
}
pick_python

IMPL="synapse"
NAME="indigo-hs.test"
HTTP_PORT="8008"
TLS_PORT="8448"
STATE_DIR="$ROOT/build/tmp/test-homeserver"
FORCE=0
DOCKER_MODE="${TEST_HOMESERVER_DOCKER:-0}"
PREPARE_ONLY=0

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --implementation|-i) IMPL="${2:-}"; shift 2 ;;
    --name) NAME="${2:-}"; shift 2 ;;
    --http-port) HTTP_PORT="${2:-}"; shift 2 ;;
    --tls-port) TLS_PORT="${2:-}"; shift 2 ;;
    --state-dir) STATE_DIR="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --prepare-only) PREPARE_ONLY=1; shift ;;
    --docker) DOCKER_MODE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "test-homeserver-start: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$IMPL" in
  synapse|conduit) ;;
  *) echo "test-homeserver-start: --implementation must be synapse or conduit" >&2; exit 2 ;;
esac

# Resolve and require the state directory to live inside this repo's build/
# directory (ignored by .gitignore /build/, so it can never be committed).
STATE_DIR="$("$PYTHON" - "$ROOT" "$STATE_DIR" <<'PY'
import os, sys
root = os.path.realpath(sys.argv[1])
target = os.path.realpath(sys.argv[2])
build = os.path.join(root, "build")
if target == build or not target.startswith(build + os.sep):
    print("test-homeserver-start: state dir must be under %s" % build, file=sys.stderr)
    sys.exit(2)
print(target)
PY
)"

PREP_ARGS=(--repo-root "$ROOT" --state-dir "$STATE_DIR" --implementation "$IMPL"
           --name "$NAME" --http-port "$HTTP_PORT" --tls-port "$TLS_PORT")
if [ "$IMPL" = "synapse" ] && [ "$DOCKER_MODE" = "1" ]; then
  # Inside the container the homeserver must listen on 0.0.0.0 to be reachable
  # through Docker's published port; the publish is bound to 127.0.0.1 on the
  # host, so nothing is exposed off-host.
  PREP_ARGS+=(--bind-address 0.0.0.0)
fi
if [ "$FORCE" = 1 ]; then PREP_ARGS+=(--force); fi

"$PYTHON" "$ROOT/scripts/test-homeserver-prepare.py" "${PREP_ARGS[@]}"

if [ "$PREPARE_ONLY" = 1 ]; then
  echo "homeserver: prepared only (no server started): $STATE_DIR"
  exit 0
fi

stop_now() {
  "$ROOT/scripts/test-homeserver-stop.sh" --state-dir "$STATE_DIR" >/dev/null 2>&1 || true
}

# Refuse to double-start if a recorded process is still alive.
for pidfile in "$STATE_DIR/server.pid" "$STATE_DIR/tls-proxy.pid"; do
  if [ -f "$pidfile" ]; then
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      echo "test-homeserver-start: process $pid ($pidfile) is still running; stop it first" >&2
      exit 1
    fi
  fi
done

# Find or install the homeserver binary (passwords never go on any command line).
SERVER_BIN=""
LOG_FILE="$STATE_DIR/synapse.log"
if [ "$IMPL" = "synapse" ]; then
  if [ "$DOCKER_MODE" = "1" ]; then
    SERVER_BIN=""
  elif [ -n "${SYNAPSE_BIN:-}" ]; then
    SERVER_BIN="$SYNAPSE_BIN"
  elif [ -x "$STATE_DIR/venv/bin/synapse_homeserver" ]; then
    SERVER_BIN="$STATE_DIR/venv/bin/synapse_homeserver"
  elif command -v synapse_homeserver >/dev/null 2>&1; then
    SERVER_BIN="$(command -v synapse_homeserver)"
  elif [ "${TEST_HOMESERVER_INSTALL:-0}" = "1" ]; then
    echo "test-homeserver: installing matrix-synapse into $STATE_DIR/venv (logs: $STATE_DIR/pip.log)" >&2
    if ! python3 -m venv "$STATE_DIR/venv" >>"$STATE_DIR/pip.log" 2>&1; then
      echo "test-homeserver-start: python3 -m venv failed; see $STATE_DIR/pip.log" >&2
      exit 1
    fi
    if ! "$STATE_DIR/venv/bin/python" -m pip install --quiet --disable-pip-version-check \
        "${TEST_HOMESERVER_SYNAPSE_SPEC:-matrix-synapse}" >>"$STATE_DIR/pip.log" 2>&1; then
      echo "test-homeserver-start: pip install matrix-synapse failed; see $STATE_DIR/pip.log" >&2
      exit 1
    fi
    SERVER_BIN="$STATE_DIR/venv/bin/synapse_homeserver"
  else
    echo "test-homeserver-start: synapse_homeserver not found." >&2
    echo "  Set SYNAPSE_BIN=/path/to/synapse_homeserver, or TEST_HOMESERVER_INSTALL=1 to install it into $STATE_DIR/venv." >&2
    exit 1
  fi
else
  if [ -n "${CONDUIT_BIN:-}" ]; then
    SERVER_BIN="$CONDUIT_BIN"
  elif command -v conduit >/dev/null 2>&1; then
    SERVER_BIN="$(command -v conduit)"
  elif command -v conduwuit >/dev/null 2>&1; then
    SERVER_BIN="$(command -v conduwuit)"
  else
    echo "test-homeserver-start: conduit binary not found; set CONDUIT_BIN=/path/to/conduit" >&2
    exit 1
  fi
  LOG_FILE="$STATE_DIR/conduit.log"
fi
if [ "$IMPL" = "synapse" ] && [ "$DOCKER_MODE" = "1" ]; then
  command -v docker >/dev/null 2>&1 || { echo "test-homeserver-start: docker client not found" >&2; exit 1; }
  if ! docker info >/dev/null 2>&1; then
    echo "test-homeserver-start: docker daemon is not running; start Docker or use TEST_HOMESERVER_INSTALL=1" >&2
    exit 1
  fi
  DOCKER_IMAGE="${TEST_HOMESERVER_DOCKER_IMAGE:-ghcr.io/element-hq/synapse:latest}"
  if ! docker image inspect "$DOCKER_IMAGE" >/dev/null 2>&1; then
    echo "test-homeserver: pulling $DOCKER_IMAGE" >&2
    if ! docker pull "$DOCKER_IMAGE" >>"$STATE_DIR/pip.log" 2>&1; then
      echo "test-homeserver-start: docker pull $DOCKER_IMAGE failed; see $STATE_DIR/pip.log" >&2
      exit 1
    fi
  fi
  DOCKER_NAME="indigo-test-hs-$(basename "$STATE_DIR" | tr -cd 'a-zA-Z0-9_.-' | cut -c1-40)-$$"
  echo "$DOCKER_NAME" > "$STATE_DIR/docker.name"
elif [ "$IMPL" = "synapse" ] || [ "$IMPL" = "conduit" ]; then
  [ -x "$SERVER_BIN" ] || { echo "test-homeserver-start: homeserver binary is not executable: $SERVER_BIN" >&2; exit 1; }
fi

on_error() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "test-homeserver-start: startup failed (rc=$rc); stopping processes; logs are in $STATE_DIR" >&2
    stop_now
  fi
}
trap on_error EXIT

if [ "$IMPL" = "synapse" ] && [ "$DOCKER_MODE" = "1" ]; then
  # Mount the state dir at the same absolute path so the paths in
  # homeserver.yaml resolve identically inside the container. Only the
  # loopback ports are published on the host; the container has no network
  # access to anything else it needs.
  docker run --rm --name "$DOCKER_NAME" \
    -v "$STATE_DIR:$STATE_DIR" -w "$STATE_DIR" \
    -p "127.0.0.1:$HTTP_PORT:$HTTP_PORT" \
    --entrypoint python "$DOCKER_IMAGE" \
    -m synapse.app.homeserver -c "$STATE_DIR/homeserver.yaml" >>"$LOG_FILE" 2>&1 &
  echo "$!" > "$STATE_DIR/server.pid"
  echo "$DOCKER_NAME" > "$STATE_DIR/docker.name"
elif [ "$IMPL" = "synapse" ]; then
  ( cd "$STATE_DIR" && exec "$SERVER_BIN" -c "$STATE_DIR/homeserver.yaml" ) >>"$LOG_FILE" 2>&1 &
  echo "$!" > "$STATE_DIR/server.pid"
else
  ( cd "$STATE_DIR" && exec "$SERVER_BIN" -c "$STATE_DIR/conduit.toml" ) >>"$LOG_FILE" 2>&1 &
  echo "$!" > "$STATE_DIR/server.pid"
fi

# Wait for the loopback HTTP listener to answer /_matrix/client/versions.
ready=0
i=0
while [ "$i" -lt 90 ]; do
  if "$PYTHON" - "$HTTP_PORT" <<'PY'
import sys, urllib.request
url = "http://127.0.0.1:%s/_matrix/client/versions" % sys.argv[1]
try:
    with urllib.request.urlopen(url, timeout=2) as r:
        body = r.read(65536)
        ok = r.status == 200 and b'"versions"' in body
except Exception:
    ok = False
sys.exit(0 if ok else 1)
PY
  then
    ready=1
    break
  fi
  if ! kill -0 "$(cat "$STATE_DIR/server.pid")" 2>/dev/null; then
    echo "test-homeserver-start: homeserver exited during startup; see $LOG_FILE" >&2
    exit 1
  fi
  sleep 1
  i=$((i + 1))
done
if [ "$ready" != 1 ]; then
  echo "test-homeserver-start: homeserver not ready within 90s; see $LOG_FILE" >&2
  exit 1
fi

# TLS terminator in front of the loopback HTTP listener.
"$PYTHON" "$ROOT/scripts/test-homeserver-tls-proxy.py" \
  --listen-host 127.0.0.1 --listen-port "$TLS_PORT" \
  --upstream-host 127.0.0.1 --upstream-port "$HTTP_PORT" \
  --cert "$STATE_DIR/server.pem" --key "$STATE_DIR/server-key.pem" \
  --server-name "$NAME" >>"$STATE_DIR/tls-proxy.log" 2>&1 &
echo "$!" > "$STATE_DIR/tls-proxy.pid"
sleep 1

# Register the ephemeral throwaway account (values stay in credentials.json).
"$PYTHON" "$ROOT/scripts/test-homeserver-register.py" \
  --state-dir "$STATE_DIR" --url "http://127.0.0.1:$HTTP_PORT"

# Verify the exact host-side path the relay will use: TLS to 127.0.0.1:tls-port
# with SNI/Host <name>, checked against the generated CA.
"$PYTHON" "$ROOT/scripts/test-homeserver-check.py" --state-dir "$STATE_DIR"

echo "homeserver: started ($IMPL)"
echo "state_dir: $STATE_DIR"
echo "server_name: $NAME"
echo "mapping (VIOLET_NET_HOSTS): $(cat "$STATE_DIR/mapping.json")"
echo "ca_cert (for VIOLET_SSL_CERTS): $STATE_DIR/ca.pem"
echo "credentials_file: $STATE_DIR/credentials.json (mode 0600; values never printed)"
echo "stop: $ROOT/scripts/test-homeserver-stop.sh --state-dir $STATE_DIR [--purge]"

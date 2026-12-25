# Local / cheap-VPS test homeserver runbook (Indigo + VioletOS QEMU)

This runbook describes a **throwaway** Synapse or Conduit test homeserver for
Indigo/VioletOS QEMU work, the scripts that create and clean it up, and how
the VioletOS QEMU relay reaches it. It is for local or test-only VPS use:
never a production account, never a public homeserver with open registration,
never committed credentials.

Fogona handset gate stays **OPEN**; QEMU is **AArch64 only**. Nothing here
changes the handset.

## Scripts and owned paths

All generated state goes under the ignored `build/` tree (`.gitignore` has
`/build/`), by default `build/tmp/test-homeserver/`, mode `0700`; credential
and config files are mode `0600`:

| File | Purpose |
| --- | --- |
| `scripts/test-homeserver-start.sh` | Prepare ephemeral state, start Synapse (native binary, venv install, or Docker container) / Conduit on `127.0.0.1:8008`, start the TLS proxy on `127.0.0.1:8448`, register the throwaway account, verify TLS/versions/login, print non-secret summary. Auto-selects a Python linked against OpenSSL 3+ for TLS 1.3 (override with `TEST_HOMESERVER_PYTHON`). |
| `scripts/test-homeserver-prepare.py` | Generate random credentials/secrets, local CA + server cert (SAN `DNS:<name>`), Synapse `homeserver.yaml` (with `msc3575_enabled: true`) or Conduit `conduit.toml`, and `mapping.json`. |
| `scripts/test-homeserver-register.py` | Register the throwaway account over the loopback HTTP listener and save `user_id`/`access_token` in `credentials.json` (0600). |
| `scripts/test-homeserver-tls-proxy.py` | TLS terminator in front of the loopback HTTP listener; uses the generated cert; logs no request data. |
| `scripts/test-homeserver-check.py` | Verify TLS (SNI + hostname verification against `ca.pem`), `GET /_matrix/client/versions`, and password login; prints statuses only. |
| `scripts/test-homeserver-probe.py` | Probe simplified Sliding Sync (initial, query-`pos` long-poll, body-`pos` ignored), classic `GET /v3/sync` fallback, and a second device login/whoami; prints statuses only. |
| `scripts/test-homeserver-test-config.py` | Create a throwaway room + canary message, verify it through simplified Sliding Sync, write `test-config.json` and the `VIOLET_INITFS_EXTRA` profile (`initfs-extra/etc/indigo/test-config.json`). |
| `scripts/test-homeserver-stop.sh` | Stop the proxy and homeserver; `--purge` deletes the state directory. |

Secrets hygiene built into the scripts:

- Username, password, `registration_shared_secret`, `macaroon_secret_key`,
  `form_secret` and TLS private keys are generated fresh per run with
  Python's `secrets` module, never from fixed values.
- Passwords are never passed on a command line, never printed to stdout or
  stderr, and never written to logs. The scripts run with `umask 077`, no
  `set -x`, state dir `0700`, secret files `0600`.
- `credentials.json` and `homeserver.yaml` live only under `build/tmp/...`
  (ignored by git). Do not paste them into issues, commits, or CI logs.
- Stop with `--purge` when done. Never enable public registration on a
  homeserver reachable from the internet; the script binds the homeserver
  and TLS proxy to `127.0.0.1` only.

## How the VioletOS QEMU relay reaches a homeserver

The relevant code is read-only reference in the pinned VioletOS checkout
(`violetos-pin.txt`: `262b9f2ac2a462dc34b758f72cc566b5e422dd0c`):
`runtime/open/names.rs`, `runtime/open/net.rs`, `runtime/open/netlink.rs`,
`tools/net_relay.py`, and host tests `tools/test_net_relay.py`,
`tools/test_net_layout.py`.

### Guest DNS and stand-in addresses

- The guest resolver never sends DNS off the phone. On AArch64 the Open
  Runtime forwards socket calls to the network bridge (`netlink.rs`), which
  owns the `Names` table (`names.rs`); on QEMU `tools/net_relay.py` serves
  the Radio/socket pages from the host.
- An `A` question for a public name gets a stand-in address in
  `198.18.0.0/15` (`BASE = 0xc612_0000`, host parts `1..=0x1fffe`), handed out
  in rotation, per owner, bounded (`PER_OWNER = 256`, `CAP = 2304`). It is a
  transport token, not a real destination.
- Only `A` records get addresses. `AAAA` and other types get no records so
  programs fall back to IPv4.
- `localhost` and names under `.localhost` get `127.0.0.1` / `::1` from the
  resolver, never a stand-in, and never go to Radio or the relay. Loopback
  sockets stay inside the phone (`runtime/open/loopback.rs`).
- Names whose last label is numeric (`10.0.0.9`, `167772169`,
  `0x0a000009`, `10.9`, etc.) are refused with `NXDOMAIN`; a stand-in address
  with no name behind it for that owner is `Stale` and fails with
  `EHOSTUNREACH` instead of being dialled.
- On a `connect` to a stand-in address, the Open Runtime looks the name up
  and writes the **hostname** (not the 198.18.0.x address) into the socket
  slot handed to the relay. The port is the port the app asked for (e.g.
  `443` for `https://`).

### `VIOLET_NET_HOSTS` and the stand-in mapping

`tools/net_relay.py`'s `Relay` reads `VIOLET_NET_HOSTS` as a JSON object at
construction time (when `tools/run.py` starts `NetRelay(ram)`; `cargo xtask
stage1` — like the original `run_stage1.py` — uses `run.main`, so setting the
variable in its environment is enough):

```json
{"indigo-hs.test": "127.0.0.1:8448"}
```

- Key lookup in `Relay.route`: `hosts.get(name)` first (bare name: applies to
  every port and **overrides the requested port** with the mapped port), then
  `hosts.get(f"{host}:{port}")` (`name:port` form). Example per-port form:
  `{"indigo-hs.test:443": "127.0.0.1:8448"}`. For UDP send, only the
  `name:port` form is consulted (`pump_udp`).
- Value is `host:port` on the **host** running QEMU. The relay dials it with
  the host's sockets, so `127.0.0.1:8448` is valid there; the guest never
  dials `127.0.0.1`. A VPS address such as `203.0.113.10:8448` works too.
- The relay refuses a slot whose `name` is a numeric IPv4 address; the guest
  must use a hostname. `.violet` names are companion endpoints and fail
  without the companion relay. Do not put `198.18.x.y` into
  `VIOLET_NET_HOSTS`; the guest never gives the relay the stand-in IP for a
  named host.
- TLS SNI and certificate hostname validation use the **guest hostname**
  (`Host: indigo-hs.test`), not the mapped host/port. The server certificate
  must have `SAN DNS:indigo-hs.test` even though the relay connects to
  `127.0.0.1:8448`.
- Exact QEMU-relay mapping this runbook uses:

  ```sh
  VIOLET_NET_HOSTS="$(cat build/tmp/test-homeserver/mapping.json)"
  # content: {"indigo-hs.test": "127.0.0.1:8448"}
  ```

### Egress guard implications (Agent A dependency)

Current `indigo-net/src/egress.rs` allows `198.18.0.0/15` as a documented
platform exception (`is_stand_in_v4`; guest selftest logs
`standin_allowed=true`), while loopback, RFC1918, link-local, CGNAT,
multicast/reserved and IPv4-mapped private addresses are blocked. Agent A
will gate the `198.18.0.0/15` allowance behind a **QEMU-only feature**:

- Builds of `indigo-net` used with the QEMU relay must enable that QEMU-only
  feature, otherwise every guest hostname (`matrix.org`, `indigo-hs.test`,
  ...) resolves to a stand-in and is refused by the egress guard (fail
  closed).
- Literal `127.0.0.1` / `localhost` targets stay blocked (`egress_blocked
  target=localhost resolved=127.0.0.1 reason=loopback`). Always address the
  test homeserver by a non-localhost hostname; the host-side `127.0.0.1`
  appears only in the relay mapping.
- The handset path uses real lwIP DNS/Radio, not stand-ins; the Fogona
  handset gate remains open and is not changed by this work.

## TLS certificate guidance

`scripts/test-homeserver-prepare.py` creates a local test CA (`ca.pem`,
`ca-key.pem`, ECDSA P-256, SHA-256, `CA:TRUE`, `keyCertSign`/`cRLSign`) and a
server certificate (`server.pem`, `server-key.pem`, `SAN DNS:<name>`,
`extendedKeyUsage=serverAuth`). `test-homeserver-tls-proxy.py` terminates TLS
with it (minimum TLS 1.2; with OpenSSL 3/Python 3.12 it negotiates TLS 1.3,
which `indigo-net` requires). Synapse and Conduit both run plain HTTP on
`127.0.0.1:8008` behind this proxy, so the certificate setup is the same for
either implementation.

How the guest trusts a local CA:

1. Build the image with `VIOLET_SSL_CERTS=/path/to/roots.pem`. In VioletOS
   `tools/build_initfs.py` (`root_certificates()`), setting `VIOLET_SSL_CERTS`
   **replaces** the root bundle placed at `/etc/ssl/certs/ca-certificates.crt`
   with the PEM blocks from that file (canonicalized/sorted). It is used by
   VioletOS apps that read the system trust store.
2. If the guest also needs public roots (e.g. other HTTPS tests), combine
   them before packing:

   ```sh
   cat /etc/ssl/certs/ca-certificates.crt build/tmp/test-homeserver/ca.pem \
     > build/tmp/test-homeserver/roots.pem
   # macOS: /etc/ssl/cert.pem is an alternative; or use `security find-certificate -a -p`
   ```

3. Rebuild/repackage the initfs after changing `VIOLET_SSL_CERTS`.

Important caveats:

- **Stage 1 `indigo-net` does not read `VIOLET_SSL_CERTS` or
  `/etc/ssl/certs` today**: `indigo-net/src/bin/indigo-net.rs` builds its
  `RootCertStore` from the embedded `webpki-roots` crate only. A local test
  CA therefore works for VioletOS apps that use the system store and for the
  host-side `test-homeserver-check.py`, but **not** for the current Stage 1
  `indigo-net` binary. For Stage 1 against a local test homeserver you would
  need either a later change to load the system/custom root store (out of
  scope here; crates are not modified) or a certificate valid under public
  roots (a real domain on a cheap VPS with Let's Encrypt, mapped through
  `VIOLET_NET_HOSTS`/DNS).
- Stage 1 `indigo-core`/`indigo-net` hardcode host `matrix.org`. Mapping
  `{"matrix.org": "127.0.0.1:8448"}` routes the connect to the local proxy,
  but TLS validation still requires a publicly valid certificate for
  `matrix.org`; a local CA cannot satisfy that. Use a custom guest app (or a
  later stage) with `<name>` = the test server's hostname to exercise the
  local homeserver over the relay.
- Valid-certificate option (cheap VPS): use a real domain as `--name` and
  provide a publicly trusted certificate (e.g. Let's Encrypt via certbot /
  Caddy / nginx) on port 443/8448; no custom CA or `VIOLET_SSL_CERTS` needed.
  Keep the homeserver bound to loopback and terminate TLS with the proxy or a
  reverse proxy that has the valid certificate. `test-homeserver-check.py`
  verifies against `ca.pem`, so for a public cert either skip it or verify
  with the host trust store manually.
- On macOS, the system Python may link LibreSSL and negotiate only TLS 1.2;
  use a Python with OpenSSL 3 (e.g. the VioletOS build venv or Homebrew
  Python 3.12) when testing `indigo-net`'s TLS 1.3 requirement.

## Exact commands: local test homeserver

Run from the Indigo worktree root.

### Synapse (Docker image, native binary, or venv install)

```sh
# Option A: Docker container (validated with ghcr.io/element-hq/synapse:latest
# = Synapse 1.167.1; start Docker Desktop first, e.g. `open -a Docker`)
TEST_HOMESERVER_DOCKER=1 TEST_HOMESERVER_PYTHON=$HOME/.local/bin/python3.11 \
  ./scripts/test-homeserver-start.sh --docker --implementation synapse --name indigo-hs.test

# Option B: existing Synapse executable (synapse_homeserver on PATH or SYNAPSE_BIN=...)
./scripts/test-homeserver-start.sh --implementation synapse --name indigo-hs.test

# Option C: create build/tmp/test-homeserver/venv and pip install matrix-synapse
# (pin with TEST_HOMESERVER_SYNAPSE_SPEC=matrix-synapse==<version> if desired;
# current Synapse needs Python 3.10+, so point python3 at 3.11+ or run with
# TEST_HOMESERVER_PYTHON)
TEST_HOMESERVER_INSTALL=1 ./scripts/test-homeserver-start.sh \
  --implementation synapse --name indigo-hs.test
```

Note: `ghcr.io/matrix-org/synapse:latest` is frozen at 1.98.0 and lacks
simplified Sliding Sync; use `ghcr.io/element-hq/synapse:latest` (or the
venv pip install) for Sliding Sync tests. In Docker mode the state directory
is bind-mounted at the same absolute path and Synapse listens on `0.0.0.0`
inside the container, published only to `127.0.0.1` on the host
(`--bind-address 0.0.0.0` is passed to prepare.py; the default remains
`127.0.0.1` for native/venv runs). The validation record, exact config,
Sliding Sync verdict and classic `/sync` fallback spec are in
[`docs/test-homeserver-validation.md`](test-homeserver-validation.md).

`test-homeserver-start.sh` generates state, starts Synapse on
`127.0.0.1:8008`, starts the TLS proxy on `127.0.0.1:8448`, waits for
`/_matrix/client/versions`, registers the random throwaway account via the
Client-Server API (`m.login.dummy`, UIA session retry handled), stores
credentials in `build/tmp/test-homeserver/credentials.json` (0600), and runs
the TLS check. It prints only non-secret paths and the mapping.

### Conduit

```sh
CONDUIT_BIN=/path/to/conduit ./scripts/test-homeserver-start.sh \
  --implementation conduit --name indigo-hs.test
```

The generated `conduit.toml` follows Conduit 0.8-style keys (`[global]`,
`allow_registration = true`, bind `127.0.0.1`). Adjust if your Conduit or
conduwuit version expects different keys; the TLS proxy and mapping stay the
same.

### Verify and stop

```sh
# Start already ran the check; it can be rerun any time (use a Python with
# OpenSSL 3+ for TLS 1.3; test-homeserver-start.sh picks one automatically):
$HOME/.local/bin/python3.11 scripts/test-homeserver-check.py --state-dir build/tmp/test-homeserver
# Expected lines (values never printed):
#   check: versions status=200 tls=TLSv1.3 server_name=indigo-hs.test cert=valid
#   check: login status=200 token=received(not printed) user_id_stored=true

# Probe simplified Sliding Sync / classic sync / second device login:
$HOME/.local/bin/python3.11 scripts/test-homeserver-probe.py --state-dir build/tmp/test-homeserver

# Seed a throwaway room + canary and write Stage 2 test-config.json +
# build/tmp/test-homeserver/initfs-extra/etc/indigo/test-config.json:
$HOME/.local/bin/python3.11 scripts/test-homeserver-test-config.py --state-dir build/tmp/test-homeserver

# Stop and delete all ephemeral state (credentials, DB, certs, logs, test-config):
./scripts/test-homeserver-stop.sh --state-dir build/tmp/test-homeserver --purge
```

`test-config.json` fields are `hostname`, `username`, `password`,
`unlock_passphrase`, `room_id`, `canary_message`, `ca_cert` (guest path
`/etc/ssl/certs/ca-certificates.crt`). Never commit it; inject it into the
guest image with:

```sh
VIOLET_INITFS_EXTRA="$PWD/build/tmp/test-homeserver/initfs-extra" \
VIOLET_SSL_CERTS="$PWD/build/tmp/test-homeserver/ca.pem" \
  ./scripts/package-stage1-aarch64.sh

# Stage 2 CP3/CP4 package scripts take the same two variables:
VIOLET_INITFS_EXTRA="$PWD/build/tmp/test-homeserver/initfs-extra" \
VIOLET_SSL_CERTS="$PWD/build/tmp/test-homeserver/ca.pem" \
  ./scripts/package-stage2-cp4-aarch64.sh
```

`mapping.json` contains:

```json
{"indigo-hs.test": "127.0.0.1:8448"}
```

### Run QEMU with the mapping

Build/package the Stage 1 image, trusting the local CA for apps that read the
system store (the existing `scripts/package-stage1-aarch64.sh` runs
`make qemu-image`, which runs `build_initfs.py`; set `VIOLET_SSL_CERTS` in its
environment). `VIOLETOS_DIR` points at the pinned VioletOS checkout.

```sh
# 1. Optional: build/package the image with the local CA in the guest trust store
VIOLET_SSL_CERTS="$PWD/build/tmp/test-homeserver/ca.pem" \
VIOLETOS_DIR=$HOME/violetos-indigo-base \
  ./scripts/package-stage1-aarch64.sh

# 2. Boot QEMU with the relay mapping (relay reads VIOLET_NET_HOSTS from env;
#    TCG is the safe accelerator in local/QEMU test setups)
VIOLETOS_DIR=$HOME/violetos-indigo-base \
VIOLET_NET_HOSTS="$(cat build/tmp/test-homeserver/mapping.json)" \
VIOLET_EMULATOR_ACCEL=tcg \
  cargo xtask stage1
```

Notes:

- The Stage 1 runner (`cargo xtask stage1`, ported from `run_stage1.py`) still
  exercises the hardcoded `matrix.org` Stage 1 proof; with the mapping above and
  a local homeserver,
  Stage 1's `indigo-net` TLS check would fail certificate validation (see TLS
  caveats above). The mapping and image trust-store path are what any
  non-hardcoded Matrix client app in the guest needs:
  `https://indigo-hs.test/...` -> guest DNS answers `198.18.0.x` -> app
  connects to stand-in:443 -> Open Runtime passes `indigo-hs.test:443` to the
  relay -> `VIOLET_NET_HOSTS` maps it to `127.0.0.1:8448` -> TLS proxy with
  `SAN DNS:indigo-hs.test` -> Synapse/Conduit on `127.0.0.1:8008`.
- For a custom guest app launched through `run.py`/`home_grid`, pass the same
  `VIOLET_NET_HOSTS` in the environment before `run.py` constructs
  `NetRelay(ram)`.
- Do not use `localhost` or `127.0.0.1` as the guest URL hostname: the guest
  resolver returns loopback for `localhost`, loopback never reaches the relay,
  and the egress guard blocks it.

## Cheap-VPS option

Keep the VPS throwaway and bounded:

1. Start the homeserver on the VPS with the same script, bound to loopback:

   ```sh
   # on the VPS (after checking out Indigo or copying scripts/):
   TEST_HOMESERVER_INSTALL=1 ./scripts/test-homeserver-start.sh \
     --implementation synapse --name test-hs.example.net
   ```

2. Never expose `8008`/`8448` open-registration ports to the internet. Either
   run QEMU on the VPS itself with
   `VIOLET_NET_HOSTS='{"test-hs.example.net":"127.0.0.1:8448"}'`, or tunnel
   the TLS port to the machine running QEMU:

   ```sh
   ssh -N -L 8448:127.0.0.1:8448 user@vps-address
   # then QEMU side uses the local mapping:
   VIOLET_NET_HOSTS='{"test-hs.example.net":"127.0.0.1:8448"}'
   ```

3. For clients that require a publicly trusted certificate (including Stage 1
   `indigo-net`), use a real domain with a Let's Encrypt certificate
   on the VPS reverse proxy/TLS terminator, or a real domain with the
   generated CA only for apps built with `VIOLET_SSL_CERTS`. When the guest
   resolves the real domain, the relay can also dial it directly by hostname
   (no `VIOLET_NET_HOSTS` needed); or map it to the VPS IP:port.
4. Tear down/purge the state directory and destroy the throwaway VPS or image
   after testing; registration is open in the generated config by design (it
   must stay loopback-only).

## Validation status and limitations

- Validated against a **real Synapse 1.167.1** Docker container (Python
  3.13.18, OpenSSL 3.5.10) with Python 3.11.16 / OpenSSL 3.5.8 on the host:
  register, TLS 1.3 check, password login, simplified Sliding Sync (query
  `pos` long-poll), classic `GET /v3/sync` fallback, and a second device
  login all pass. A minimal standalone guest probe booted in QEMU AArch64
  verified DNS stand-in, relay mapping, TLS 1.3 with the local CA via
  `VIOLET_SSL_CERTS`, `/versions`, login and simplified Sliding Sync from the
  guest. See [`docs/test-homeserver-validation.md`](test-homeserver-validation.md)
  for exact commands, flags, outputs and the classic `/sync` fallback spec.
- Conduit/conduwuit was not installed or validated against a real server.
- The venv `TEST_HOMESERVER_INSTALL=1` path was not run (Docker was used).
- Stage 2 `indigo-core`/`indigo-net` (with the `test-homeserver` feature) are
  now built and run in the guest by the CP3/CP4 harnesses (`cargo xtask
  stage2-cp3`, `cargo xtask stage2-cp4`, ported from `run_stage2_cp3.py` and
  `run_stage2_cp4.py`); the standalone guest probe above was the earlier
  proof. Stage 1 `indigo-net`'s embedded `webpki-roots` limitation remains
  true for Stage 1 builds; Stage 2 `test-homeserver` builds trust the local CA
  via `VIOLET_SSL_CERTS` + `/etc/indigo/test-config.json`.
- CI execution of `.github/workflows/indigo-arm64-ci.yml` is unverified
  locally (YAML/shell syntax validated only).

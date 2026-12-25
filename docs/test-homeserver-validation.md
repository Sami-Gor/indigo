# Local test homeserver: validation against real Synapse

Validated on 2026-12-22 against a real Synapse using the scripts in this
worktree (`homeserver-validation` branch, base was a pre-rewrite commit, no longer available). All generated
state lived under the ignored `build/tmp/test-homeserver/` directory and was
not committed; credentials/tokens/passwords/passphrases are never printed.

> **Post-CP4 status (updated for `main` `8088c7fa736e2cffb98214be139acda637cef84f`):** this document records
> the original host/probe validation at `homeserver-validation` (pre-rewrite commit, no longer available).
> Stage 2 CP3/CP4 subsequently built and ran the production
> `indigo-core`/`indigo-net` binaries with the `test-homeserver` feature
> against this real Synapse in QEMU AArch64: CP3 (pre-rewrite commit, no longer available) exercised
> password login + encrypted session restore; CP4 (merged on `main` at `8088c7fa736e2cffb98214be139acda637cef84f`)
> exercised classic `GET /v3/sync` initial + incremental, `/keys/query`, and
> in-guest explicit-only SAS scenarios (two in-guest `SasSession` instances
> using the authenticated device identity). The optional CP4 post-merge host
> smoke was skipped after the throwaway homeserver state was purged; the host
> live check had passed during CP4 implementation via
> `scripts/test-homeserver-cp4-verify.py` (TLS 1.3, 0-hit secret scan).

## Versions and runtime

| Component | Version / detail |
| --- | --- |
| Synapse | `ghcr.io/element-hq/synapse:latest` = **1.167.1** (Python 3.13.18, OpenSSL 3.5.10) |
| Docker engine | 29.8.0 (Docker Desktop, started with `open -a Docker`; daemon was initially down) |
| Host TLS proxy / check Python | `$HOME/.local/bin/python3.11` = Python 3.11.16, **OpenSSL 3.5.8** |
| System Python | 3.9.6 with LibreSSL 2.8.3 (TLS 1.2 max; not used when a Python with OpenSSL 3+ is found) |
| Server name / ports | `indigo-hs.test`, HTTP `127.0.0.1:8008`, TLS `127.0.0.1:8448` |

Note: `ghcr.io/matrix-org/synapse:latest` is frozen at **1.98.0** (2024) and
does **not** include simplified Sliding Sync (`experimental_features` has no
`msc3575_enabled` there). Use `ghcr.io/element-hq/synapse:latest` (or a recent
PyPI `matrix-synapse` in a venv) for a real Sliding Sync test server.

## Exact commands

```sh
# 1. Start the real Synapse container + TLS proxy + throwaway account + checks
TEST_HOMESERVER_DOCKER=1 TEST_HOMESERVER_PYTHON=$HOME/.local/bin/python3.11 \
  ./scripts/test-homeserver-start.sh --docker --implementation synapse --name indigo-hs.test

# 2. Probe simplified Sliding Sync, classic /sync, and a second device login
$HOME/.local/bin/python3.11 scripts/test-homeserver-probe.py \
  --state-dir build/tmp/test-homeserver

# 3. Create a throwaway room + canary, write test-config.json and the
#    VIOLET_INITFS_EXTRA profile
$HOME/.local/bin/python3.11 scripts/test-homeserver-test-config.py \
  --state-dir build/tmp/test-homeserver

# 4. Re-run TLS/versions/login check at any time
$HOME/.local/bin/python3.11 scripts/test-homeserver-check.py \
  --state-dir build/tmp/test-homeserver

# 5. Stop and purge all ephemeral state (DB, creds, certs, logs, test-config)
./scripts/test-homeserver-stop.sh --state-dir build/tmp/test-homeserver --purge
```

`test-homeserver-start.sh` launches the image as:

```sh
docker run --rm --name "$DOCKER_NAME" \
  -v "$STATE_DIR:$STATE_DIR" -w "$STATE_DIR" \
  -p "127.0.0.1:8008:8008" \
  --entrypoint python ghcr.io/element-hq/synapse:latest \
  -m synapse.app.homeserver -c "$STATE_DIR/homeserver.yaml"
```

Generated `homeserver.yaml` (non-secret shape):

- `server_name: "indigo-hs.test"`, `public_baseurl: "https://indigo-hs.test/"`
- One HTTP listener: `port: 8008`, `type: http`, `bind_addresses: ["0.0.0.0"]`
  (only inside the container; Docker publishes it to `127.0.0.1` on the
  host), `tls: false`, `x_forwarded: false`, `resources: [client]`,
  `compress: false`
- `database: sqlite3` at `<state>/homeserver.db`; `media_store_path`
  `<state>/media`
- `enable_registration: true`, `enable_registration_without_verification: true`
  (loopback-only throwaway server)
- `experimental_features: {msc3575_enabled: true}` (default already true on
  1.167.1; set explicitly)
- `rc_login` raised (`per_second: 1000`, `burst_count: 1000` for address,
  account, failed_attempts) so register/check/probe/test-config/second-device
  logins do not hit HTTP 429
- Random `registration_shared_secret`, `macaroon_secret_key`, `form_secret`
  (0600 config, never printed)

`scripts/test-homeserver-check.py` output against real Synapse:

```
check: versions status=200 tls=TLSv1.3 server_name=indigo-hs.test cert=valid
check: login status=200 token=received(not printed) user_id_stored=true
```

## Simplified Sliding Sync (MSC3575/MSC4186) verdict

**Supported** by Synapse 1.167.1 with the generated config.

- `GET /_matrix/client/versions`:
  `unstable_features["org.matrix.simplified_msc3575"] == true`;
  `org.matrix.simplified_msc3575.stable` is **absent/false**. Use the
  unstable path:
  `POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync`
- `Content-Type: application/json`; auth `Authorization: Bearer <access_token>`.
- Required config: `experimental_features: {msc3575_enabled: true}` (already
  in generated `homeserver.yaml`; default true on 1.167.1).
- Request body (must include `required_state` on every list; omitting it
  returns **400 `M_MISSING_PARAM` "Missing required field
  '.lists.all.required_state'"**):

```json
{
  "lists": {
    "all": {
      "ranges": [[0, 7]],
      "timeline_limit": 8,
      "required_state": [["m.room.name", ""], ["m.room.encryption", ""]]
    }
  },
  "room_subscriptions": {},
  "extensions": {
    "to_device": {"enabled": true, "limit": 16},
    "e2ee": {"enabled": true}
  }
}
```

`required_state: []` is accepted; `lists: {}` with a `room_subscriptions`
entry is accepted. `room_subscriptions` is a map
`{room_id: {timeline_limit: <=8, required_state: [...]}}`.

- **`pos` and `timeout` are query parameters, not body fields** (MSC4186
  simplified Sliding Sync):
  `POST .../sync?timeout=<ms>&pos=<next_pos>`
  - First request (`?timeout=0`, no `pos`) returns immediately.
  - Incremental request with `?timeout=750&pos=<pos>` waited ~763 ms and
    returned the same `pos`; with a message sent during the poll it returned
    in ~600 ms with the room timeline.
  - Putting `pos` in the JSON body is ignored by Synapse: response returns
    immediately (~9–52 ms measured). A Sliding Sync client must put `pos` in
    the query string.
  - `timeout` is milliseconds; use `<=1000` ms in QEMU tests.
- Response fields observed (1.167.1, room with a canary message):

```text
pos                      opaque string (returned; may advance on each response)
lists.all                {count, ops:[{op:"SYNC", range:[0,7], room_ids:[...]}]}
rooms.<room_id>          {
  name, initial,
  notification_count, highlight_count, bump_stamp,
  joined_count, invited_count,
  required_state: [state events],
  timeline: [events up to timeline_limit],
  limited, prev_batch, num_live
}
extensions.to_device     {next_batch, events:[...]}   (events for this device)
extensions.e2ee          {device_one_time_keys_count:{"signed_curve25519":N},
                          device_unused_fallback_key_types:[...]}
```

- Long-poll wakes with new room events; with no events the response still
  returns top-level `extensions`, `lists`, `pos`, `rooms` (rooms may be `{}`)
  after the timeout.
- A to-device event sent to the device appeared in
  `extensions.to_device.events` (1 event) on the next request.
- No `device_lists` field exists in the simplified response; the Sliding
  Sync equivalent is the `e2ee` extension plus room `required_state`
  (`m.room.encryption`, member events) — the classic `/v3/sync` fallback must
  consume `device_lists` from `/v3/sync` instead.

## Classic `POST /_matrix/client/v3/sync` fallback

Use this if the Stage 2 client binary cannot use the unstable simplified
endpoint (it is supported here, so this is a documented fallback). **CP4
implementation note:** the landed CP4 guest uses this classic `GET /v3/sync`
path for its minimal sync parse/persist and in-guest SAS/trust round-trip; the
simplified Sliding Sync engine was not used by CP4.

- **`GET` only**: Synapse returns **405 `M_UNRECOGNIZED`** for
  `POST /_matrix/client/v3/sync` on 1.167.1. Use
  `GET /_matrix/client/v3/sync?...` with `Authorization: Bearer <token>` and
  `Accept: application/json`.
- Query parameters:
  - `timeout=<ms>` (bounded long-poll; `0` returns immediately; `750` waited
    ~764 ms with no changes).
  - `since=<next_batch>` on every request after the first.
  - `filter=<url-encoded JSON>` minimal inline filter:

    ```json
    {
      "presence": {"not_types": ["*"]},
      "account_data": {"types": []},
      "room": {
        "timeline": {"limit": 8},
        "state": {"types": ["m.room.name", "m.room.encryption", "m.room.member"]},
        "ephemeral": {"types": []},
        "account_data": {"types": []}
      },
      "to_device": {"limit": 16}
    }
    ```

- Response fields core needs (observed on 1.167.1):
  - `next_batch` — always present; opaque cursor for the next `since`.
  - `rooms.join.<room_id>` — present when the account is joined to a room:
    - `timeline.events` (bounded by `room.timeline.limit`, e.g. 8),
      `timeline.limited` (bool), `timeline.prev_batch` (string)
    - `state.events` (present)
    - `ephemeral`, `account_data`, `summary`, `unread_notifications`
      (may be empty; safe to ignore)
  - `device_one_time_keys_count` — **always present**
    (`{"signed_curve25519": N}`; `{}` or 0 counts possible)
  - `device_unused_fallback_key_types` — **always present** (array; often `[]`)
  - `to_device` — `{events: [...]}`; **omitted by Synapse 1.167.1 when
    empty**, present when a to-device event is queued (verified with a
    sendToDevice to a second device: `to_device.events` length 1). Treat
    missing as `{"events": []}`.
  - `device_lists` — `{changed:[], left:[]}`; **omitted by Synapse 1.167.1
    when there are no device-list changes** (also omitted with a
    `device_lists` filter on a quiet account). Treat missing as
    `{"changed": [], "left": []}`.
  - `presence` and `account_data` are returned unless removed by the filter.
- Response size for one room + 8 events with the minimal filter: ~2.9 KiB
  (well under the 256 KiB `MAX_SYNC_BATCH_BODY`).
- Login/whoami used by the check/probe: `POST /_matrix/client/v3/login`
  (`m.login.password` with `identifier: {type:"m.id.user", user:<localpart>}`
  plus `device_id`) and `GET /_matrix/client/v3/account/whoami` (returns
  `user_id`, `device_id`, `is_guest`).

## Two devices / second login

`probe.py` logs in a fresh device `INDIGO_PROBE`, checks `/account/whoami`,
and logs in a second device `INDIGO_SECOND` on the same throwaway account:
both return 200 with distinct `device_id` and the same `user_id`. This is
enough to run a second-device SAS flow against the same account; the room
created by `test-config.py` is joined by the throwaway account, so a second
login/device of that account sees it in sync.

## TLS and relay mapping for the QEMU guest

- Mapping (`build/tmp/test-homeserver/mapping.json`):

  ```json
  {"indigo-hs.test": "127.0.0.1:8448"}
  ```

  Set `VIOLET_NET_HOSTS="$(cat build/tmp/test-homeserver/mapping.json)"` in
  the environment of `tools/run.py` / the QEMU viewer (read when `NetRelay`
  is constructed). The guest app dials `https://indigo-hs.test/...` (port
  443); guest DNS answers with a stand-in in `198.18.0.0/15`; the Open
  Runtime hands `indigo-hs.test:443` to the relay; `VIOLET_NET_HOSTS` maps it
  to `127.0.0.1:8448` on the host.

- Certificate/CA:
  - Local test CA: `$HOME/indigo-agent-e/build/tmp/test-homeserver/ca.pem`
    (ECDSA P-256, SHA-256, `CA:TRUE`, `keyCertSign`/`cRLSign`).
  - Server cert: `SAN DNS:indigo-hs.test` (verified by host
    `check.py`/`probe.py` and by the guest).
  - `VIOLET_SSL_CERTS=$HOME/indigo-agent-e/build/tmp/test-homeserver/ca.pem`
    when building the image. In `tools/build_initfs.py` `root_certificates()`,
    `VIOLET_SSL_CERTS` **replaces** the bundle at
    `/etc/ssl/certs/ca-certificates.crt` with the PEM blocks from that file.
    For a test image that needs both public roots and the local CA, combine
    them first (`cat <public-roots> ca.pem > roots.pem`).
  - The TLS proxy (Python 3.11 + OpenSSL 3.5.8) negotiates **TLSv1.3**;
    cipher observed: `TLS13_AES_256_GCM_SHA384` on both host and guest.
    Running the proxy with macOS system Python 3.9/LibreSSL only offers TLS
    1.2, so `test-homeserver-start.sh` now auto-selects a Python linked
    against OpenSSL 3+ (or honors `TEST_HOMESERVER_PYTHON`).

## Stage 2 test config layout

Generated by `scripts/test-homeserver-test-config.py` (mode 0600 under
0700 dirs, ignored `build/tmp`; never committed):

- `build/tmp/test-homeserver/test-config.json` (host-side reference)
- `build/tmp/test-homeserver/initfs-extra/etc/indigo/test-config.json`
  (inject with `VIOLET_INITFS_EXTRA=$PWD/build/tmp/test-homeserver/initfs-extra`)

Fields (exact keys):

```json
{
  "hostname": "indigo-hs.test",
  "username": "<throwaway localpart>",
  "password": "<throwaway password>",
  "unlock_passphrase": "<random per-state passphrase>",
  "room_id": "!<random>:indigo-hs.test",
  "canary_message": "indigo test canary",
  "ca_cert": "/etc/ssl/certs/ca-certificates.crt"
}
```

- `hostname` matches `SAN DNS:` and the `VIOLET_NET_HOSTS` key.
- `username`/`password` come from `credentials.json` (the throwaway account).
- `unlock_passphrase` is random (`secrets.token_urlsafe(24)`) and persisted
  across reruns of `test-config.py` for the same state dir.
- `room_id` is a private room created by the throwaway account; the canary
  `m.room.message` body is sent there and verified visible in simplified
  Sliding Sync (`canary_visible=true`).
- `ca_cert` is the guest path populated by `VIOLET_SSL_CERTS`.

## Guest-side request test (VERIFIED in QEMU AArch64)

A minimal standalone Rust probe was built in ignored `build/tmp/guest-probe`
(not committed, no edits to `indigo-core`/`indigo-net`), using the pinned
VioletOS worktree `$HOME/violetos-agent-e` at
`23da419e3160384100f50df33b4c36ab7ba1661a` and the existing AArch64 image
from `$HOME/violetos-indigo-base/build/sel4/qemu-aarch64`:

1. Probe (rustls 0.23 TLS 1.3 only, roots loaded from
   `/etc/ssl/certs/ca-certificates.crt`, HTTP/1.1 with chunked decoding):
   reads `/etc/indigo/test-config.json`, resolves `indigo-hs.test`, opens
   TCP/443, does TLS 1.3 with hostname verification against the test CA,
   `GET /_matrix/client/versions`, `POST /_matrix/client/v3/login` with the
   throwaway credentials, and
   `POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=0`
   with the minimal body; prints statuses/booleans only.
2. The initfs was repacked (ignored `build/tmp/repack-initfs.py`) from the
   base image with: `/etc/ssl/certs/ca-certificates.crt` replaced by
   `ca.pem`, `/etc/indigo/test-config.json` added, and the probe binary
   injected as a visible app with `caps: net` in `apps/.manifests`
   (replacing the base image's `indigo-net` tile, so the home grid tap opens
   the probe; base `violetos-indigo-base` home layout expects the patched
   `indigo-core`/`indigo-net` Home tiles).
3. Booted QEMU AArch64 with:

   ```sh
   VIOLET_NET_HOSTS="$(cat build/tmp/test-homeserver/mapping.json)" \
   VIOLET_EMULATOR_ACCEL=tcg \
     python3.11 build/tmp/guest-run.py \
       $HOME/violetos-agent-e/build/sel4/qemu-aarch64
   ```

Guest output (verified):

```
indigo-probe: stage=start arch=aarch64 host=indigo-hs.test
indigo-probe: stage=getrandom result=ok bytes=32 distinct=true ...
indigo-probe: stage=dns result=ok host=indigo-hs.test ip=198.18.0.5 standin=true
indigo-probe: stage=tcp result=ok peer=198.18.0.5:443
indigo-probe: stage=tls result=ok version=TLSv1.3 cipher=TLS13_AES_256_GCM_SHA384 cert_verified=true roots=1
indigo-probe: stage=http result=ok status=200 path=/_matrix/client/versions body_bytes=1615 has_versions=true
indigo-probe: stage=login result=ok status=200 token_received=true user_id_present=true
indigo-probe: stage=sliding_sync result=ok status=200 pos_present=true rooms=1
indigo-probe: done exit=0
indigo-probe: passed in guest (getrandom, DNS, TCP, TLS 1.3, versions, login, sliding sync)
```

This verifies end to end from the QEMU guest: DNS stand-in, relay
`VIOLET_NET_HOSTS` mapping, TLS 1.3 with the local CA via `VIOLET_SSL_CERTS`,
`/versions`, password login, and simplified Sliding Sync with a room
subscription/list. As of this 2026-12-22 probe it did **not** exercise Stage 2
`indigo-core`/`indigo-net` (the probe is a standalone test app with rustls, no
`indigo-net` egress guard); the production CP3/CP4 binaries were exercised
later in QEMU (see the post-CP4 status note above). Stage 1 `indigo-net` still
hardcodes `matrix.org` and embedded `webpki-roots`, so it cannot trust this
local CA — Stage 2's `test-homeserver` feature is what makes the production
binaries use `/etc/indigo/test-config.json` + `/etc/ssl/certs`.

## Script/doc fixes made during validation

- `test-homeserver-prepare.py`:
  - `experimental_features: {msc3575_enabled: true}` added to generated
    `homeserver.yaml` (explicit; default true on Synapse 1.167.1).
  - raised `rc_login` limits so repeated test logins do not return 429.
  - added `--bind-address` (default `127.0.0.1`; Docker mode uses `0.0.0.0`
    inside the container behind a loopback-only published port).
- `test-homeserver-start.sh`:
  - added Docker mode (`--docker` / `TEST_HOMESERVER_DOCKER=1`,
    `TEST_HOMESERVER_DOCKER_IMAGE`, default
    `ghcr.io/element-hq/synapse:latest`; state dir bind-mounted at the same
    absolute path; loopback publish; container name recorded for stop).
  - auto-selects a Python linked against OpenSSL 3+ (or
    `TEST_HOMESERVER_PYTHON`) so the TLS proxy and checks negotiate TLS 1.3
    instead of macOS LibreSSL's TLS 1.2.
- `test-homeserver-stop.sh`: stops the Docker container if `docker.name`
  is present; `--purge` still removes the whole state directory.
- New `scripts/test-homeserver-probe.py`: versions/unstable_features,
  simplified Sliding Sync initial + long-poll + body-pos behavior, classic
  `/sync` initial/long-poll/POST rejection, second device login/whoami.
- New `scripts/test-homeserver-test-config.py`: creates room + canary,
  verifies canary through simplified Sliding Sync, writes
  `test-config.json` and the `VIOLET_INITFS_EXTRA` profile.

## UNVERIFIED / blockers

- Conduit/conduwuit was not installed or tested; only Synapse 1.167.1 was
  validated. Its generated `conduit.toml` remains unvalidated against a real
  Conduit.
- The Python 3.11 venv pip-install path (`TEST_HOMESERVER_INSTALL=1`) was not
  run (Docker daemon became available and the real Synapse image was used);
  scripts still support it. Current Synapse may require Python 3.10+ for a
  pip install; use a Python 3.11/3.12 venv.
- At the time of this 2026-12-22 validation, Stage 2
  `indigo-core`/`indigo-net` binaries built with the `test-homeserver` feature
  had not yet been exercised in the guest (the guest test used a standalone
  probe app). This was subsequently covered by the CP3/CP4 QEMU harnesses
  (see the post-CP4 status note above): login, session restore, classic
  `GET /v3/sync` initial+incremental, and `/keys/query` all ran in the guest.
- `device_lists.changed/left` in classic `/sync` was not observed on this
  live server (needs two distinct users sharing an encrypted room or queued
  device-list changes); the field is omitted by Synapse 1.167.1 when there
  are no changes and must be treated as optional. The CP4 live guest sync
  likewise returned 0 device changes / 0 to-device events; the parser and
  OlmMachine processing path are covered by
  `machine::tests::custom_string_and_sync_processing_roundtrip` and
  `sync::tests::parses_minimal_sync_and_wipes_body`.
- Second-device SAS/emoji verification end to end over the live Matrix
  to-device transport was not run (only a second device login/whoami was
  verified on the host; CP4 ran SAS between two in-guest `SasSession`
  instances using the authenticated device identity). An independent
  second-device SAS handshake remains **UNVERIFIED**.
- Fogona handset gate remains OPEN; QEMU is AArch64 only.

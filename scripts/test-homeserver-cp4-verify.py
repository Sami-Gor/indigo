#!/usr/bin/env python3
"""Stage 2 CP4 host live check against the local throwaway test homeserver.

Over TLS (SNI + hostname verification against the generated ca.pem) via the
same proxy name the guest uses (127.0.0.1:<tls-port>), with the throwaway
account from <state>/test-config.json:

  1. POST /_matrix/client/v3/login                 (password login -> token)
  2. GET  /_matrix/client/v3/sync?timeout=0&filter=...  (initial minimal sync)
  3. GET  /_matrix/client/v3/sync?since=<next_batch>&timeout=0 (incremental)
  4. POST /_matrix/client/v3/keys/query             (device + cross-signing keys)

Prints only statuses and booleans; never prints the password, access token,
response bodies, or message bodies.
"""
import argparse
import http.client
import json
from pathlib import Path
import socket
import ssl
import sys
from urllib.parse import quote


def fail(message):
    print("cp4-verify: failed: " + message, file=sys.stderr)
    sys.exit(1)


def request_tls(host, port, server_name, context, method, path, body=None, token=None, timeout=15.0):
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        tls = context.wrap_socket(raw, server_hostname=server_name)
        raw = tls
        headers = [
            "%s %s HTTP/1.1" % (method, path),
            "Host: %s" % server_name,
            "Accept: application/json",
            "User-Agent: indigo-test-homeserver-cp4/1",
            "Connection: close",
        ]
        payload = b""
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers.append("Content-Type: application/json")
            headers.append("Content-Length: %d" % len(payload))
        if token:
            headers.append("Authorization: Bearer " + token)
        tls.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + payload)
        response = http.client.HTTPResponse(tls)
        response.begin()
        data = response.read()
        status = response.status
        version = tls.version()
        response.close()
        return status, data, version
    finally:
        try:
            raw.close()
        except OSError:
            pass


MINIMAL_FILTER = {
    "to_device": {"limit": 10},
    "device_lists": True,
    "device_one_time_keys_count": True,
    "presence": {"not_types": ["*"]},
    "account_data": {"types": []},
    "room": {
        "timeline": {"limit": 1},
        "state": {"types": ["m.room.name", "m.room.encryption"]},
        "ephemeral": {"types": []},
        "account_data": {"types": []},
    },
}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args()

    state = Path(args.state_dir)
    try:
        cfg = json.loads((state / "test-config.json").read_text(encoding="utf-8"))
        creds = json.loads((state / "credentials.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail("cannot read test-config.json/credentials.json: %s" % exc)
    server_name = cfg["hostname"]
    tls_port = int(creds["tls_port"])
    ca_cert = creds.get("ca_cert") or str(state / "ca.pem")
    if "matrix.org" in server_name or server_name == "localhost":
        fail("forbidden server name")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    try:
        context.load_verify_locations(cafile=ca_cert)
    except (OSError, ssl.SSLError) as exc:
        fail("cannot load CA %s: %s" % (ca_cert, exc))

    # 1. Password login.
    login = {
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": cfg["username"]},
        "password": cfg["password"],
        "initial_device_display_name": "indigo-cp4-verify",
    }
    try:
        status, data, tls_version = request_tls(
            "127.0.0.1", tls_port, server_name, context, "POST", "/_matrix/client/v3/login",
            body=login, timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS login failed: %s" % type(exc).__name__)
    if status != 200:
        fail("login status=%d" % status)
    doc = json.loads(data.decode("utf-8"))
    token = doc.get("access_token") or ""
    user_id = doc.get("user_id") or ""
    if not token or not user_id:
        fail("login response missing token/user")
    print("cp4-verify: login status=200 tls=%s token_redacted=true" % tls_version)

    # 2. Initial minimal /sync.
    filter_q = quote(json.dumps(MINIMAL_FILTER, separators=(",", ":")), safe="")
    try:
        status, data, tls_version = request_tls(
            "127.0.0.1", tls_port, server_name, context, "GET",
            "/_matrix/client/v3/sync?timeout=0&filter=" + filter_q,
            token=token, timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS /sync failed: %s" % type(exc).__name__)
    if status != 200:
        fail("initial sync status=%d" % status)
    sync_doc = json.loads(data.decode("utf-8"))
    next_batch = sync_doc.get("next_batch") or ""
    if not next_batch:
        fail("initial sync has no next_batch")
    to_device_present = "to_device" in sync_doc
    device_lists_present = "device_lists" in sync_doc
    print(
        "cp4-verify: sync_initial status=200 tls=%s parity=GET min_filter=true "
        "next_batch_present=true to_device_present=%s device_lists_present=%s"
        % (tls_version, "true" if to_device_present else "false", "true" if device_lists_present else "false")
    )

    # 3. Incremental /sync with since=<next_batch>.
    try:
        status, data, tls_version = request_tls(
            "127.0.0.1", tls_port, server_name, context, "GET",
            "/_matrix/client/v3/sync?timeout=0&since=" + quote(next_batch, safe=""),
            token=token, timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS incremental /sync failed: %s" % type(exc).__name__)
    if status != 200:
        fail("incremental sync status=%d" % status)
    inc_doc = json.loads(data.decode("utf-8"))
    inc_next = inc_doc.get("next_batch") or ""
    if not inc_next:
        fail("incremental sync has no next_batch")
    print("cp4-verify: sync_incremental status=200 tls=%s since_used=true next_batch_present=true" % tls_version)

    # 4. keys/query for our own user (device keys + cross-signing).
    body = {"device_keys": {user_id: []}, "timeout": 5000}
    try:
        status, data, tls_version = request_tls(
            "127.0.0.1", tls_port, server_name, context, "POST", "/_matrix/client/v3/keys/query",
            body=body, token=token, timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS keys/query failed: %s" % type(exc).__name__)
    if status != 200:
        fail("keys/query status=%d" % status)
    kq = json.loads(data.decode("utf-8"))
    device_keys = kq.get("device_keys") or {}
    user_devices = device_keys.get(user_id) or {}
    device_keys_present = isinstance(user_devices, dict) and len(user_devices) > 0
    # Cross-signing key sections may be present (and possibly empty for a
    # throwaway account without cross-signing set up).
    cross_signing_sections = [k for k in ("master_keys", "self_signing_keys", "user_signing_keys") if k in kq]
    print(
        "cp4-verify: keys_query status=200 tls=%s device_keys_present=%s devices=%d cross_signing_sections=%d"
        % (tls_version, "true" if device_keys_present else "false", len(user_devices), len(cross_signing_sections))
    )
    # A throwaway account that has only logged in has no uploaded device keys
    # yet; the response shape (device_keys + cross-signing sections) is what
    # this live check verifies. Device-key trust is computed in core tests.
    print(
        "cp4-verify: keys_query_shape device_keys_section=%s cross_signing_section=%s"
        % (
            "true" if isinstance(kq.get("device_keys"), dict) else "false",
            "true" if len(cross_signing_sections) > 0 else "false",
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

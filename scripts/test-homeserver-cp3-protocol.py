#!/usr/bin/env python3
"""Stage 2 CP3 host protocol check against the local throwaway test homeserver.

Uses the throwaway credentials from <state>/test-config.json over TLS (SNI +
hostname verification against the generated ca.pem), reaching the same proxy
name the guest uses (127.0.0.1:<tls-port>):

  1. POST /_matrix/client/v3/login            (password login -> user_id,
                                               device_id, access_token)
  2. GET  /_matrix/client/v3/account/whoami   (token login / validation:
                                               same user_id and device_id)

Prints only statuses and booleans; never prints the password, access token,
response body, or request headers.
"""
import argparse
import http.client
import json
from pathlib import Path
import socket
import ssl
import sys


def fail(message):
    print("cp3-protocol: failed: " + message, file=sys.stderr)
    sys.exit(1)


def request_tls(host, port, server_name, context, method, path, body=None, token=None, timeout=10.0):
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        tls = context.wrap_socket(raw, server_hostname=server_name)
        raw = tls
        headers = [
            "%s %s HTTP/1.1" % (method, path),
            "Host: %s" % server_name,
            "Accept: application/json",
            "User-Agent: indigo-test-homeserver-cp3/1",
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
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

    # 1. Password login (same body shape indigo-core builds).
    login = {
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": cfg["username"]},
        "password": cfg["password"],
        "initial_device_display_name": "indigo-cp3-protocol",
    }
    try:
        status, data, tls_version = request_tls(
            "127.0.0.1", tls_port, server_name, context, "POST", "/_matrix/client/v3/login",
            body=login, timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS login failed: %s" % type(exc).__name__)
    if status != 200:
        fail("password login status=%d" % status)
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError:
        fail("login response was not JSON")
    token = doc.get("access_token") or ""
    user_id = doc.get("user_id") or ""
    device_id = doc.get("device_id") or ""
    if not token or not user_id or not device_id:
        fail("login response missing user_id/device_id/access_token")
    print("cp3-protocol: password_login status=200 tls=%s user_id_present=true device_id_present=true token_redacted=true"
          % tls_version)

    # 2. Token login / validation: whoami with the bearer token.
    try:
        status, data, _ = request_tls(
            "127.0.0.1", tls_port, server_name, context, "GET",
            "/_matrix/client/v3/account/whoami", token=token, timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS whoami failed: %s" % type(exc).__name__)
    if status != 200:
        fail("whoami status=%d" % status)
    try:
        who = json.loads(data.decode("utf-8"))
    except ValueError:
        fail("whoami response was not JSON")
    user_match = who.get("user_id") == user_id
    device_match = who.get("device_id") in (None, device_id)
    if not user_match or not device_match:
        fail("whoami mismatch user_match=%s device_match=%s" % (user_match, device_match))
    print("cp3-protocol: token_whoami status=200 user_match=true device_match=%s token_redacted=true"
          % ("true" if device_match else "false"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

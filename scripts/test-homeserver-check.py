#!/usr/bin/env python3
"""Verify the local test homeserver over TLS as the guest name would reach it.

Connects to 127.0.0.1:<tls-port> (the same target VIOLET_NET_HOSTS maps the
chosen server name to), performs the TLS handshake with SNI and hostname
verification for <server-name> against the generated ca.pem, then:

  1. GET  /_matrix/client/versions  (expects 200 and a "versions" field)
  2. POST /_matrix/client/v3/login  (password login with the throwaway account)

Prints only statuses and TLS facts; never prints the password, access token,
response body, or request headers.

Python 3.9+; standard library only.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import sys


def fail(message):
    print("check: failed: " + message, file=sys.stderr)
    sys.exit(1)


def request_tls(host, port, server_name, context, method, path, body=None, timeout=10.0):
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        tls = context.wrap_socket(raw, server_hostname=server_name)
        raw = tls
        headers = [
            "%s %s HTTP/1.1" % (method, path),
            "Host: %s" % server_name,
            "Accept: application/json",
            "User-Agent: indigo-test-homeserver-check/1",
            "Connection: close",
        ]
        payload = b""
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers.append("Content-Type: application/json")
            headers.append("Content-Length: %d" % len(payload))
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
        creds = json.loads((state / "credentials.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail("cannot read credentials.json: %s" % exc)
    server_name = creds["server_name"]
    tls_port = int(creds["tls_port"])
    ca_cert = creds.get("ca_cert") or str(state / "ca.pem")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    try:
        context.load_verify_locations(cafile=ca_cert)
    except (OSError, ssl.SSLError) as exc:
        fail("cannot load CA %s: %s" % (ca_cert, exc))

    try:
        status, data, tls_version = request_tls(
            "127.0.0.1", tls_port, server_name, context, "GET", "/_matrix/client/versions",
            timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS request to %s via 127.0.0.1:%d failed: %s: %s"
             % (server_name, tls_port, type(exc).__name__, exc))
    if status != 200:
        fail("versions status=%d" % status)
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError:
        fail("versions response was not JSON")
    if "versions" not in doc:
        fail("versions response has no 'versions' field")
    print("check: versions status=200 tls=%s server_name=%s cert=valid" % (tls_version, server_name))

    login = {
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": creds["username"]},
        "password": creds["password"],
        "device_id": "INDIGO_TEST_CHECK",
        "initial_device_display_name": "Indigo QEMU test check",
    }
    try:
        status, data, _ = request_tls(
            "127.0.0.1", tls_port, server_name, context, "POST", "/_matrix/client/v3/login",
            body=login, timeout=args.timeout,
        )
    except (OSError, ssl.SSLError) as exc:
        fail("TLS login to %s failed: %s" % (server_name, type(exc).__name__))
    if status != 200:
        errcode = "unknown"
        try:
            errcode = json.loads(data.decode("utf-8")).get("errcode", "unknown")
        except (ValueError, AttributeError):
            pass
        fail("login status=%d errcode=%s" % (status, errcode))
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError:
        fail("login response was not JSON")
    if not doc.get("access_token"):
        fail("login response has no access_token")
    print("check: login status=200 token=received(not printed) user_id_stored=%s"
          % ("true" if doc.get("user_id") else "false"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

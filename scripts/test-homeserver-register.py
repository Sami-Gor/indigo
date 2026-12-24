#!/usr/bin/env python3
"""Register the ephemeral throwaway account on the local test homeserver.

Reads username/password from credentials.json (mode 0600, under build/tmp),
posts to the homeserver's loopback HTTP listener (never over the network),
and stores the returned user_id and access token back into credentials.json
(0600). No secret is printed, logged, or placed on a command line.

Python 3.9+; standard library only.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request


def fail(message):
    print("register: error: " + message, file=sys.stderr)
    sys.exit(1)


def post_json(url, payload, timeout):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": "indigo-test-homeserver/1"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read().decode("utf-8", errors="replace") or "{}")
        except ValueError:
            body = {}
        return exc.code, body


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--url", default=None, help="home server HTTP base URL (default: loopback from credentials.json)")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    os.umask(0o077)
    state = Path(args.state_dir)
    creds_path = state / "credentials.json"
    try:
        creds = json.loads(creds_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail("cannot read %s: %s" % (creds_path, exc))

    base = args.url or ("http://%s:%d" % (creds.get("http_host", "127.0.0.1"), int(creds["http_port"])))
    username = creds["username"]
    password = creds["password"]
    endpoint = base.rstrip("/") + "/_matrix/client/v3/register?kind=user"

    body = {
        "username": username,
        "password": password,
        "device_id": creds.get("device_id", "INDIGO_TEST"),
        "initial_device_display_name": "Indigo QEMU test",
        "inhibit_login": False,
        "auth": {"type": "m.login.dummy"},
    }
    status, answer = post_json(endpoint, body, args.timeout)
    attempts = 0
    # Synapse may ask for a UIA session first (401 with flows/session); retry once with it.
    while status == 401 and answer.get("session") and attempts < 2:
        attempts += 1
        auth = {"type": "m.login.dummy", "session": answer["session"]}
        body["auth"] = auth
        status, answer = post_json(endpoint, body, args.timeout)

    if status != 200:
        errcode = answer.get("errcode", "unknown")
        # Print status and Matrix errcode only: never the response body or credentials.
        print("register: failed status=%d errcode=%s" % (status, errcode), file=sys.stderr)
        return 1
    if not answer.get("user_id") or not answer.get("access_token"):
        print("register: failed status=200 missing=user_id_or_access_token", file=sys.stderr)
        return 1

    creds.update({
        "user_id": answer["user_id"],
        "access_token": answer["access_token"],
        "registered_device_id": answer.get("device_id", creds.get("device_id", "")),
        "registered_at_unix": int(time.time()),
    })
    tmp = creds_path.with_name(".credentials.json.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(creds, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(str(tmp), 0o600)
    os.replace(str(tmp), str(creds_path))
    print("register: ok status=200 user_id_stored=true access_token_stored=true (values not printed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Seed a throwaway room/canary and write the Stage 2 test-config.json.

Uses the running local test homeserver (scripts/test-homeserver-start.sh) and
the throwaway account in credentials.json. Creates a private room, sends a
canary m.room.message, and confirms via simplified Sliding Sync that the
canary event is visible in the room timeline.

Writes, all under build/tmp (ignored by git, 0700 dirs / 0600 files):
  - <state>/test-config.json                     (host-side reference)
  - <state>/initfs-extra/etc/indigo/test-config.json
    (point VIOLET_INITFS_EXTRA at <state>/initfs-extra to inject it into the
     guest image at /etc/indigo/test-config.json)

test-config.json fields:
  hostname           test homeserver name the guest dials (e.g. indigo-hs.test)
  username           throwaway Matrix localpart (no @ or :server)
  password           throwaway account password
  unlock_passphrase  random passphrase for the Stage 2 encrypted session store
  room_id            throwaway room id the account is joined to
  canary_message     m.room.message body used as a sync/decrypt canary
  ca_cert            guest path of the trust bundle (/etc/ssl/certs/ca-certificates.crt),
                     populated by building the image with VIOLET_SSL_CERTS=<state>/ca.pem

Prints only statuses/booleans/paths; never prints credentials, tokens or the
passphrase.

Python 3.9+; standard library only.
"""
import argparse
import http.client
import json
import os
import secrets
import socket
import ssl
import sys
from pathlib import Path

SIMPLIFIED_PATH = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"
GUEST_CA_PATH = "/etc/ssl/certs/ca-certificates.crt"


def fail(message):
    print("test-config: failed: " + message, file=sys.stderr)
    sys.exit(1)


def write_private(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(str(path.parent), 0o700)
    tmp = path.with_name("." + path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(str(tmp), mode)
    os.replace(str(tmp), str(path))


def request_tls(context, port, server_name, method, path, body=None, token=None, timeout=15.0):
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    tls = context.wrap_socket(raw, server_hostname=server_name)
    try:
        headers = [
            "%s %s HTTP/1.1" % (method, path),
            "Host: %s" % server_name,
            "Accept: application/json",
            "User-Agent: indigo-test-homeserver-test-config/1",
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
        response.close()
        return status, data
    finally:
        try:
            raw.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--canary", default="indigo test canary")
    parser.add_argument("--room-name", default="Indigo Test Room")
    parser.add_argument("--force-room", action="store_true", help="create a new room even if test-config.json has one")
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args()

    os.umask(0o077)
    state = Path(args.state_dir).resolve()
    creds = json.loads((state / "credentials.json").read_text(encoding="utf-8"))
    server_name = creds["server_name"]
    tls_port = int(creds["tls_port"])
    ca_cert = creds.get("ca_cert") or str(state / "ca.pem")
    config_path = state / "test-config.json"

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.load_verify_locations(cafile=ca_cert)

    status, data = request_tls(context, tls_port, server_name, "POST", "/_matrix/client/v3/login", {
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": creds["username"]},
        "password": creds["password"],
        "device_id": "INDIGO_HOSTSEED",
        "initial_device_display_name": "Indigo test config seeding",
    }, timeout=args.timeout)
    if status != 200:
        fail("login status=%d" % status)
    token = json.loads(data.decode("utf-8")).get("access_token")
    if not token:
        fail("login response had no access_token")
    print("test-config: login status=200 token=received(not printed)")

    existing = {}
    if config_path.is_file() and not args.force_room:
        try:
            existing = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            existing = {}

    def simplified_sync(room_id):
        body = {
            "lists": {},
            "room_subscriptions": {
                room_id: {
                    "timeline_limit": 8,
                    "required_state": [["m.room.name", ""], ["m.room.encryption", ""]],
                }
            } if room_id else {},
            "extensions": {"to_device": {"enabled": True, "limit": 16}, "e2ee": {"enabled": True}},
        }
        return request_tls(context, tls_port, server_name, "POST", SIMPLIFIED_PATH + "?timeout=0",
                           body, token=token, timeout=args.timeout)

    room_id = existing.get("room_id") if isinstance(existing.get("room_id"), str) else None
    if room_id:
        status, data = simplified_sync(room_id)
        if status != 200:
            room_id = None
        else:
            doc = json.loads(data.decode("utf-8"))
            if room_id not in doc.get("rooms", {}):
                room_id = None
        print("test-config: reused_room=%s" % ("true" if room_id else "false"))

    if not room_id:
        status, data = request_tls(context, tls_port, server_name, "POST",
                                   "/_matrix/client/v3/createRoom",
                                   {"name": args.room_name, "preset": "private_chat"},
                                   token=token, timeout=args.timeout)
        if status != 200:
            fail("createRoom status=%d" % status)
        room_id = json.loads(data.decode("utf-8")).get("room_id")
        if not room_id:
            fail("createRoom response had no room_id")
        print("test-config: createRoom status=200 room_created=true")

    canary = args.canary
    txn = "indigo-canary-" + secrets.token_hex(6)
    quoted_room = room_id.replace("!", "%21").replace(":", "%3A")
    status, data = request_tls(
        context, tls_port, server_name, "PUT",
        "/_matrix/client/v3/rooms/%s/send/m.room.message/%s" % (quoted_room, txn),
        {"msgtype": "m.text", "body": canary}, token=token, timeout=args.timeout)
    if status != 200:
        fail("send canary status=%d errcode=%s"
             % (status, json.loads(data.decode("utf-8")).get("errcode", "unknown")))
    print("test-config: send_canary status=200 event_id_stored=true")

    # Verify the canary is visible through simplified Sliding Sync.
    status, data = simplified_sync(room_id)
    seen = False
    if status == 200:
        doc = json.loads(data.decode("utf-8"))
        for event in doc.get("rooms", {}).get(room_id, {}).get("timeline", []):
            if event.get("type") == "m.room.message" and event.get("content", {}).get("body") == canary:
                seen = True
                break
    print("test-config: simplified_sync_canary status=%d canary_visible=%s"
          % (status, "true" if seen else "false"))
    if not seen:
        fail("canary not visible in simplified Sliding Sync room timeline")

    unlock_passphrase = existing.get("unlock_passphrase") if isinstance(existing.get("unlock_passphrase"), str) and existing.get("unlock_passphrase") else None
    if not unlock_passphrase:
        unlock_passphrase = secrets.token_urlsafe(24)

    test_config = {
        "hostname": server_name,
        "username": creds["username"],
        "password": creds["password"],
        "unlock_passphrase": unlock_passphrase,
        "room_id": room_id,
        "canary_message": canary,
        "ca_cert": GUEST_CA_PATH,
    }
    text = json.dumps(test_config, indent=2, sort_keys=True) + "\n"
    write_private(config_path, text, 0o600)
    profile_dir = state / "initfs-extra"
    injected = profile_dir / "etc" / "indigo" / "test-config.json"
    write_private(injected, text, 0o600)
    print("test-config: wrote %s (mode 0600; values not printed)" % config_path)
    print("test-config: wrote %s for VIOLET_INITFS_EXTRA=%s" % (injected, profile_dir))
    print("test-config: fields=%s" % ",".join(sorted(test_config.keys())))
    print("test-config: ca_for_VIOLET_SSL_CERTS=%s" % ca_cert)
    print("test-config: room_id_present=true canary_verified=true unlock_passphrase_stored=true")
    return 0


if __name__ == "__main__":
    sys.exit(main())

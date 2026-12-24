#!/usr/bin/env python3
"""Probe a running local test homeserver over TLS for Stage 2 sync support.

Checks, using the throwaway account in build/tmp/.../credentials.json:

  1. GET  /_matrix/client/versions  (unstable_features for simplified Sliding
     Sync: org.matrix.simplified_msc3575 / org.matrix.simplified_msc3575.stable)
  2. POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync
     - initial request (timeout=0): status, top-level keys, rooms/extensions
     - incremental long-poll: `pos` is passed as a *query parameter* (MSC4186
       simplified Sliding Sync; a body `pos` is ignored by Synapse and returns
       immediately), measures elapsed time
  3. Classic fallback GET /_matrix/client/v3/sync with a minimal inline JSON
     filter, plus an incremental long-poll with since/timeout; also records
     that POST /v3/sync is not accepted.
  4. Second device login (fresh device_id) and /account/whoami.

Prints only statuses, booleans, key names, byte counts and timings; never
prints passwords, access tokens, response bodies or request headers.

Python 3.9+; standard library only.
"""
import argparse
import http.client
import json
import socket
import ssl
import sys
import time
import urllib.parse
from pathlib import Path

SIMPLIFIED_PATH = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"
CLASSIC_PATH = "/_matrix/client/v3/sync"


def fail(message):
    print("probe: failed: " + message, file=sys.stderr)
    sys.exit(1)


class Client:
    def __init__(self, host, port, server_name, ca_cert, timeout=15.0):
        self.host = host
        self.port = port
        self.server_name = server_name
        self.timeout = timeout
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.check_hostname = True
        self.context.load_verify_locations(cafile=ca_cert)

    def request(self, method, path, body=None, token=None, timeout=None):
        timeout = self.timeout if timeout is None else timeout
        raw = socket.create_connection((self.host, self.port), timeout=timeout)
        tls = self.context.wrap_socket(raw, server_hostname=self.server_name)
        try:
            headers = [
                "%s %s HTTP/1.1" % (method, path),
                "Host: %s" % self.server_name,
                "Accept: application/json",
                "User-Agent: indigo-test-homeserver-probe/1",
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
            content_type = response.getheader("Content-Type", "")
            version = tls.version()
            response.close()
            return status, content_type, data, version
        finally:
            try:
                raw.close()
            except OSError:
                pass


def login(client, creds, device_id, display_name):
    body = {
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": creds["username"]},
        "password": creds["password"],
        "device_id": device_id,
        "initial_device_display_name": display_name,
    }
    status, _, data, _ = client.request("POST", "/_matrix/client/v3/login", body)
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError:
        doc = {}
    return status, doc


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--longpoll-ms", type=int, default=750)
    args = parser.parse_args()

    state = Path(args.state_dir)
    try:
        creds = json.loads((state / "credentials.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail("cannot read credentials.json: %s" % exc)
    ca_cert = creds.get("ca_cert") or str(state / "ca.pem")
    client = Client("127.0.0.1", int(creds["tls_port"]), creds["server_name"], ca_cert, args.timeout)

    # 1. versions / unstable_features
    status, ctype, data, tls_version = client.request("GET", "/_matrix/client/versions")
    if status != 200:
        fail("versions status=%d" % status)
    versions_doc = json.loads(data.decode("utf-8"))
    unstable = versions_doc.get("unstable_features", {})
    print("probe: versions status=200 tls=%s cert=valid server_name=%s"
          % (tls_version, creds["server_name"]))
    print("probe: unstable_features org.matrix.simplified_msc3575=%s org.matrix.simplified_msc3575.stable=%s"
          % (bool(unstable.get("org.matrix.simplified_msc3575")),
             bool(unstable.get("org.matrix.simplified_msc3575.stable"))))

    # Login a fresh device (also proves a second device/login works).
    status, login_doc = login(client, creds, "INDIGO_PROBE", "Indigo probe")
    if status != 200 or not login_doc.get("access_token"):
        fail("probe login status=%d errcode=%s" % (status, login_doc.get("errcode", "unknown")))
    token = login_doc["access_token"]
    print("probe: login status=200 device_id=%s token=received(not printed)"
          % login_doc.get("device_id", "INDIGO_PROBE"))

    status, _, data, _ = client.request("GET", "/_matrix/client/v3/account/whoami", token=token)
    who = json.loads(data.decode("utf-8")) if status == 200 else {}
    print("probe: whoami status=%d device_match=%s"
          % (status, who.get("device_id") == "INDIGO_PROBE"))

    # 2a. Simplified Sliding Sync initial request.
    ss_body = {
        "lists": {
            "all": {
                "ranges": [[0, 7]],
                "timeline_limit": 8,
                "required_state": [["m.room.name", ""], ["m.room.encryption", ""]],
            }
        },
        "room_subscriptions": {},
        "extensions": {
            "to_device": {"enabled": True, "limit": 16},
            "e2ee": {"enabled": True},
        },
    }
    status, ctype, data, _ = client.request(
        "POST", SIMPLIFIED_PATH + "?timeout=0", ss_body, token=token)
    print("probe: simplified_sync initial status=%d content_type=%s bytes=%d"
          % (status, ctype.split(";")[0], len(data)))
    ss_doc = {}
    if status == 200:
        ss_doc = json.loads(data.decode("utf-8"))
        extensions = ss_doc.get("extensions", {})
        e2ee = extensions.get("e2ee", {})
        to_device = extensions.get("to_device", {})
        print("probe: simplified_sync keys=%s rooms=%d to_device_events=%s e2ee_otk=%s"
              % (",".join(sorted(ss_doc.keys())), len(ss_doc.get("rooms", {})),
                 "events" in to_device,
                 "device_one_time_keys_count" in e2ee))
        pos = ss_doc.get("pos")
        if pos:
            query = urllib.parse.urlencode({"timeout": str(args.longpoll_ms), "pos": pos})
            t0 = time.monotonic()
            status2, _, data2, _ = client.request(
                "POST", SIMPLIFIED_PATH + "?" + query, ss_body, token=token,
                timeout=args.timeout)
            elapsed = time.monotonic() - t0
            doc2 = json.loads(data2.decode("utf-8")) if status2 == 200 else {}
            print("probe: simplified_sync longpoll status=%d elapsed_ms=%d same_pos=%s keys=%s"
                  % (status2, int(elapsed * 1000), doc2.get("pos") == pos,
                     ",".join(sorted(doc2.keys()))))
            # Probe body pos is ignored by Synapse (simplified MSC4186 uses query pos).
            t0 = time.monotonic()
            status3, _, _, _ = client.request(
                "POST", SIMPLIFIED_PATH + "?timeout=%d" % args.longpoll_ms,
                dict(ss_body, pos=pos), token=token)
            elapsed3 = time.monotonic() - t0
            print("probe: simplified_sync body_pos status=%d elapsed_ms=%d (ignored_if_small)"
                  % (status3, int(elapsed3 * 1000)))
    else:
        try:
            err = json.loads(data.decode("utf-8"))
            print("probe: simplified_sync errcode=%s error=%s"
                  % (err.get("errcode", "unknown"), str(err.get("error", ""))[:120]))
        except ValueError:
            print("probe: simplified_sync errcode=non_json")

    # 3. Classic /sync fallback.
    classic_filter = {
        "presence": {"not_types": ["*"]},
        "account_data": {"types": []},
        "room": {
            "timeline": {"limit": 8},
            "state": {"types": ["m.room.name", "m.room.encryption", "m.room.member"]},
            "ephemeral": {"types": []},
            "account_data": {"types": []},
        },
        "to_device": {"limit": 16},
    }
    query = urllib.parse.urlencode({
        "timeout": "0",
        "filter": json.dumps(classic_filter, separators=(",", ":")),
    })
    status, ctype, data, _ = client.request("GET", CLASSIC_PATH + "?" + query, token=token)
    print("probe: classic_sync initial status=%d content_type=%s bytes=%d"
          % (status, ctype.split(";")[0], len(data)))
    if status == 200:
        classic = json.loads(data.decode("utf-8"))
        present = [k for k in ("next_batch", "to_device", "device_lists",
                               "device_one_time_keys_count",
                               "device_unused_fallback_key_types",
                               "rooms", "account_data", "presence") if k in classic]
        absent = [k for k in ("next_batch", "to_device", "device_lists",
                              "device_one_time_keys_count",
                              "device_unused_fallback_key_types") if k not in classic]
        join = classic.get("rooms", {}).get("join", {})
        timeline_events = 0
        for room in join.values():
            timeline_events += len(room.get("timeline", {}).get("events", []))
        print("probe: classic_sync keys_present=%s keys_absent=%s join_rooms=%d timeline_events=%d"
              % (",".join(present), ",".join(absent) or "none",
                 len(join), timeline_events))
        since = classic.get("next_batch")
        if since:
            query2 = urllib.parse.urlencode({
                "since": since, "timeout": str(args.longpoll_ms), "filter": json.dumps(classic_filter, separators=(",", ":")),
            })
            t0 = time.monotonic()
            status2, _, data2, _ = client.request("GET", CLASSIC_PATH + "?" + query2, token=token)
            elapsed = time.monotonic() - t0
            doc2 = json.loads(data2.decode("utf-8")) if status2 == 200 else {}
            print("probe: classic_sync longpoll status=%d elapsed_ms=%d keys=%s"
                  % (status2, int(elapsed * 1000), ",".join(sorted(doc2.keys()))))
    else:
        print("probe: classic_sync errcode=%s"
              % json.loads(data.decode("utf-8")).get("errcode", "unknown"))

    status, _, data, _ = client.request("POST", CLASSIC_PATH + "?timeout=0", {}, token=token)
    print("probe: classic_sync POST status=%d errcode=%s"
          % (status, json.loads(data.decode("utf-8")).get("errcode", "none") if data else "none"))

    # 4. Second device login (same throwaway account, distinct device_id).
    status, second = login(client, creds, "INDIGO_SECOND", "Indigo second device")
    token2 = second.get("access_token")
    print("probe: second_device_login status=%d device_id=%s token_received=%s"
          % (status, second.get("device_id", "INDIGO_SECOND"), bool(token2)))
    if token2:
        status, _, data, _ = client.request("GET", "/_matrix/client/v3/account/whoami", token=token2)
        who2 = json.loads(data.decode("utf-8")) if status == 200 else {}
        print("probe: second_device_whoami status=%d device_match=%s same_user=%s"
              % (status, who2.get("device_id") == "INDIGO_SECOND",
                 who2.get("user_id") == who.get("user_id")))
    return 0


if __name__ == "__main__":
    sys.exit(main())

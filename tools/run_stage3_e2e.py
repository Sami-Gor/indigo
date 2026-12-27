#!/usr/bin/env python3
"""Stage 3 end-to-end emulator journey (VioletOS AArch64 QEMU).

One journey, ordered phases, per-phase PASS/FAIL and a JSON + markdown summary:

  P1 first boot       fresh /data, empty transcript renders, rows 0..31 clean
  P2 session create   login over TLS 1.3, session.enc + session-epoch, epoch E0,
                      indigo-core Cap::Net denial probes (EACCES / 13)
  P3 message round-trip  keypad message sent encrypted over TLS 1.3 (local test
                      homeserver + trusted CA), transcript frame hash changes,
                      egress guard blocks planted 127.0.0.1 / 169.254.169.254,
                      untrusted CA rejected cleanly (no panic)
  P4 lock / unlock    screen off/on mid-typing preserves the draft (3C-03)
  P5 reboot + resume  session restores with no epoch regression; older
                      session.enc swapped in is rejected as session_rollback
  P6 stanza persistence  several messages survive reboot in order; identical
                      state gives an identical deterministic frame hash
  P7 clean shutdown   store close, fsync, plaintext scan, guard release, exit 0,
                      no panic / restart loop
  P8 summary          per-phase table, output/stage3-e2e.json, output/stage3-e2e.md

Scope: emulator journey only. Full Gate 3C (handset touch, display,
frame-budget) and Gate 3D (real Wi-Fi/WPA3, radio, battery, USB Diagnostics)
remain OPEN; see tools/e2e/hil.md and tools/run_stage3_hil.py.

Exit codes: 0 all phases PASS; 1 any failure (summary still written).
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "e2e"))
import guest  # noqa: E402

DEFAULT_STATE = ROOT / "build/tmp/test-homeserver"
STAMP_NAME = "indigo-image-provenance.json"
PHASES = [
    ("P1", "first boot"),
    ("P2", "session create"),
    ("P3", "message round-trip over TLS 1.3"),
    ("P4", "lock / unlock"),
    ("P5", "reboot + resume"),
    ("P6", "stanza persistence"),
    ("P7", "clean shutdown"),
]


def log(msg):
    print(f"stage3-e2e: {msg}", flush=True)


def fail(msg):
    print(f"stage3-e2e: FAIL — {msg}", file=sys.stderr, flush=True)


def resolve_image(arg):
    p = Path(arg).expanduser()
    if (p / "qemu64.json").exists():
        return p
    if p.suffix == ".img":
        alt = p.parent / "sel4" / "qemu-aarch64"
        if (alt / "qemu64.json").exists():
            log(f"image path {p} is a placeholder; using {alt}")
            return alt
    raise SystemExit(f"missing AArch64 image at {p} (need qemu64.json + initfs.cpio)")


def xtask_binary():
    """Build and return the workspace xtask executable for Rust homeserver commands."""
    cargo = os.environ.get("CARGO", "cargo")
    subprocess.run(
        [cargo, "build", "--quiet", "--locked", "-p", "xtask", "--bin", "xtask"],
        cwd=str(ROOT), check=True,
    )
    meta = subprocess.run(
        [cargo, "metadata", "--format-version", "1", "--no-deps"],
        cwd=str(ROOT), capture_output=True, text=True, check=True,
    )
    target = Path(json.loads(meta.stdout)["target_directory"])
    exe = target / "debug" / ("xtask.exe" if os.name == "nt" else "xtask")
    if not exe.is_file():
        raise RuntimeError(f"xtask binary not found at {exe}")
    return str(exe)


def provenance_check(image, kind, violet, state=None):
    """Verify the image provenance stamp with `cargo xtask provenance verify`.

    Returns (ok, static_reason, existing_stamp). Never prints secret data.
    """
    xtask = xtask_binary()
    cmd = [
        xtask, "provenance", "verify", "--kind", kind, "--repo", str(ROOT),
        "--violet", str(violet), "--image", str(image),
    ]
    if state is not None:
        cmd += ["--state", str(Path(state).resolve())]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    stamp = None
    stamp_path = image / STAMP_NAME
    if stamp_path.is_file():
        try:
            data = json.loads(stamp_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                stamp = data
        except (OSError, ValueError):
            pass
    if proc.returncode == 0:
        return True, "", stamp
    reason = proc.stderr.strip() or "provenance check failed"
    prefix = "image-provenance: "
    if reason.startswith(prefix):
        reason = reason[len(prefix):]
    if reason.startswith("stale image: "):
        reason = reason[len("stale image: "):]
    return False, reason, stamp


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def ensure_test_homeserver(state):
    cfg_path = state / "test-config.json"
    map_path = state / "mapping.json"
    ca_path = state / "ca.pem"
    creds_path = state / "credentials.json"
    for p in (cfg_path, map_path, ca_path, creds_path):
        if not p.is_file():
            raise SystemExit(
                f"missing {p}; run cargo xtask homeserver start and "
                "cargo xtask homeserver test-config first"
            )
    creds = json.loads(creds_path.read_text())
    if not wait_port(int(creds["tls_port"]), 2.0):
        raise SystemExit(
            "test homeserver TLS proxy is not listening; start it with "
            "cargo xtask homeserver start (state: build/tmp/test-homeserver)"
        )
    cfg = json.loads(cfg_path.read_text())
    mapping = map_path.read_text().strip()
    return cfg, mapping, ca_path, creds


def start_untrusted_proxy(state, creds, work):
    """Second TLS proxy with a server cert signed by an untrusted CA.

    Uses the xtask Rust `homeserver make-certs` helper (backdated validity like
    the trusted homeserver state, distinct CA CN) and the xtask Rust
    `homeserver tls-proxy`, so the rejection P3 asserts is specifically an
    untrusted issuer rather than a clock-validity failure.
    """
    hostname = creds["server_name"]
    http_port = int(creds["http_port"])
    port = free_port()
    d = work / "untrusted-ca"
    if d.exists():
        shutil.rmtree(str(d))
    d.mkdir(parents=True, exist_ok=True)
    xtask = xtask_binary()
    subprocess.run(
        [xtask, "homeserver", "make-certs", "--out-dir", str(d),
         "--server-name", hostname, "--ca-cn", "Indigo untrusted test CA"],
        cwd=str(ROOT), check=True,
    )
    srv_pem = d / "server.pem"
    srv_key = d / "server-key.pem"
    log_file = open(d / "proxy.log", "ab")
    proc = subprocess.Popen(
        [xtask, "homeserver", "tls-proxy",
         "--listen-host", "127.0.0.1", "--listen-port", str(port),
         "--upstream-host", "127.0.0.1", "--upstream-port", str(http_port),
         "--cert", str(srv_pem), "--key", str(srv_key), "--server-name", hostname],
        stdout=subprocess.DEVNULL, stderr=log_file, cwd=str(ROOT),
    )
    if not wait_port(port, 10.0):
        proc.terminate()
        raise SystemExit("untrusted TLS proxy did not start")
    mapping = json.dumps({hostname: f"127.0.0.1:{port}"})
    return proc, mapping, log_file

def ensure_e2e_image(image, violet, state, no_build):
    cpio_path = image / "initfs.cpio"
    cpio = cpio_path.read_bytes() if cpio_path.is_file() else b""
    apps_ok = bool(cpio) and all(
        guest.cpio_file_size(cpio, f"apps/{app}") > 0 for app in ("indigo-core", "indigo-net")
    )
    manifests_ok = bool(cpio) and all(
        f"@{app}\n".encode() in cpio for app in ("indigo-core", "indigo-net")
    )
    config_ok = bool(cpio) and guest.cpio_file_size(cpio, "etc/indigo/test-config.json") > 0
    prov_ok, prov_reason, stamp = provenance_check(image, "stage3-e2e", violet, state=state)
    if apps_ok and manifests_ok and config_ok and prov_ok:
        return cpio, stamp
    problems = []
    if not apps_ok or not manifests_ok:
        problems.append("missing E2E apps/manifests")
    if not config_ok:
        problems.append("missing test-config")
    if not prov_ok:
        problems.append(prov_reason)
    reason = "; ".join(problems)
    if no_build:
        raise SystemExit(
            f"{image} is not a fresh Stage 3 E2E image ({reason}); run "
            "cargo xtask build stage3-e2e and cargo xtask package stage3-e2e"
        )
    log(f"image is stale or incomplete ({reason}); building and packaging Indigo/VioletOS image")
    env = os.environ.copy()
    env["VIOLETOS_DIR"] = str(violet)
    env["TEST_HOMESERVER_STATE"] = str(Path(state).resolve())
    env["INDIGO_IMAGE_DIR"] = str(image)
    xtask = xtask_binary()
    subprocess.run([xtask, "build", "stage3-e2e"], cwd=str(ROOT), env=env, check=True)
    subprocess.run([xtask, "package", "stage3-e2e"], cwd=str(ROOT), env=env, check=True)
    cpio = cpio_path.read_bytes() if cpio_path.is_file() else b""
    prov_ok, prov_reason, stamp = provenance_check(image, "stage3-e2e", violet, state=state)
    if not prov_ok:
        raise SystemExit(f"packaged image provenance check failed: {prov_reason}")
    if not cpio or not all(
        guest.cpio_file_size(cpio, f"apps/{app}") > 0 for app in ("indigo-core", "indigo-net")
    ):
        raise SystemExit(f"packaged image is missing the Stage 3 E2E apps: {image}")
    return cpio, stamp


VIEWER_HEADER = r'''#!/usr/bin/env python3
import hashlib, json, os, re, sys, time
sys.path.insert(0, os.environ["INDIGO_E2E_TOOLS"])
import guest

g = guest.Session(sys.argv[1], log_out=os.environ.get("INDIGO_E2E_LOG", ""))
ECHO = os.environ["INDIGO_E2E_EVIDENCE"]
SHOTS = os.environ["INDIGO_E2E_SCREENSHOTS"]
EV = {"boot": "__BOOT_LABEL__", "phases": {}, "errors": []}

def record(pid, checks, evidence, status="PASS"):
    entry = EV["phases"].get(pid)
    if entry is None:
        EV["phases"][pid] = {"status": status, "checks": list(checks), "evidence": dict(evidence)}
    else:
        if status == "FAIL" or entry["status"] == "FAIL":
            entry["status"] = "FAIL"
        entry["checks"].extend(checks)
        entry["evidence"].update(evidence)

def phase(pid, fn):
    try:
        checks, evidence = fn()
        record(pid, checks, evidence)
        print("stage3-e2e: " + pid + " PASS", file=sys.stderr, flush=True)
    except SystemExit as se:
        if se.code in (0, guest.EXIT_REBOOT, guest.EXIT_POWER_CUT):
            raise
        EV["errors"].append(pid + ": guest failure exit " + str(se.code))
        record(pid, [], {"error": "guest failure exit " + str(se.code)}, status="FAIL")
        g.save_log()
        raise
    except BaseException as exc:
        EV["errors"].append(pid + ": " + str(exc))
        record(pid, [], {"error": str(exc)}, status="FAIL")
        g.save_log()
        print("stage3-e2e: " + pid + " FAIL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)

def transcript_digest(texts):
    h = hashlib.sha256()
    for item in texts:
        if isinstance(item, tuple):
            kind, body = item
        else:
            kind, body = "out", item
        h.update(kind.encode() + b"|" + body.encode() + b"\n")
    return h.hexdigest()

def latest_line(prefix):
    lines = [l for l in g.everything().splitlines() if prefix in l]
    if not lines:
        raise RuntimeError("missing log line: " + prefix)
    return lines[-1]

def field(line, key):
    m = re.search(r"(?:^|\s)" + re.escape(key) + r"=(\S+)", line)
    return m.group(1) if m else ""

def boot_home_net_core():
    g.boot()
    before = g.home_shown()
    g.launch("indigo-net")
    g.until("indigo-net listens", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in g.everything(), 90)
    g.until("indigo-net returns Home", lambda: g.home_shown() > before, 90)
    time.sleep(0.15)
    g.launch("indigo-core")

def conclude():
    with open(ECHO, "w", encoding="utf-8") as f:
        json.dump(EV, f, indent=2)
'''

BOOT1_BODY = r'''
try:
    boot_home_net_core()

    def p1():
        g.wait_for("indigo-e2e: empty_ready", 90)
        frame = g.last_frame("first_boot")
        if not frame:
            raise RuntimeError("missing first_boot frame line")
        if frame.get("band_zero") != "true":
            raise RuntimeError("first frame band_zero is not true")
        if frame.get("transcript_lines") != "0":
            raise RuntimeError("empty state is not empty: transcript_lines=" + str(frame.get("transcript_lines")))
        if frame.get("status") != "offline":
            raise RuntimeError("initial status is not offline: " + str(frame.get("status")))
        hits = g.band_indigo_hits()
        if hits != 0:
            raise RuntimeError(f"{hits} Indigo pixels in scanout rows 0..31")
        first = g.first_indigo_row()
        if first < 32:
            raise RuntimeError(f"Indigo pixel above y=32 (first Indigo row {first})")
        g.save_screenshot(os.path.join(SHOTS, "01-first-boot.png"))
        return (
            ["empty_transcript_rendered", "band_zero_rows_0_31", "scanout_band_clean",
             "no_pixels_above_y32"],
            {"frame_hash": frame["frame_hash"], "band_zero": True, "transcript_lines": 0,
             "transcript_hash": frame.get("transcript_hash", ""), "scanout_band_hits": hits,
             "first_indigo_row": first, "screenshot": "01-first-boot.png"},
        )

    def p2():
        g.wait_for("indigo-core: network_denied=true", 90)
        denial = latest_line("indigo-core: network_denied=true")
        for token in ("tcp_errno=13", "udp_errno=13", "tcp6_errno=13", "udp6_errno=13", "expected=EACCES"):
            if token not in denial:
                raise RuntimeError("denial probe line missing " + token)
        g.press("status")
        g.wait_for("indigo-e2e: session_create_done", 300)
        text = g.everything()
        m = re.search(r"indigo-e2e: session_create created=true session_files=2 session_epoch_file_present=true accepted_epoch=(\d+) record_epoch_after=(\d+) epoch_e0=(\d+) token_redacted=true", text)
        if not m:
            raise RuntimeError("session_create line missing or malformed")
        accepted, record_after, e0 = int(m.group(1)), int(m.group(2)), int(m.group(3))
        files = {}
        for m2 in re.finditer(r"indigo-e2e: session_file rel=(\S+) size=(\d+) sha256=([0-9a-f]{64})", text):
            files[m2.group(1)] = {"size": int(m2.group(2)), "sha256": m2.group(3)}
        for rel in ("session.enc", "session-epoch"):
            if rel not in files:
                raise RuntimeError("missing session file digest for " + rel)
        if not re.search(r"indigo-net: http_request id=\d+ method=POST path=/_matrix/client/v3/login status=200 body_bytes=\d+ tls=TLSv1\.3", text):
            raise RuntimeError("login did not go through indigo-net over TLS 1.3")
        frame = g.last_frame("session_created")
        if not frame or frame.get("status") != "online":
            raise RuntimeError("session_created frame missing or not online")
        g.save_screenshot(os.path.join(SHOTS, "02-session-created.png"))
        return (
            ["session_created", "session_enc_and_epoch_written", "epoch_recorded",
             "cap_net_denied_eacces", "login_tls13"],
            {"epoch_e0": e0, "accepted_epoch": accepted, "record_epoch_after": record_after,
             "session_files": files, "frame_hash": frame["frame_hash"],
             "denial": {"tcp_errno": 13, "udp_errno": 13, "tcp6_errno": 13, "udp6_errno": 13},
             "screenshot": "02-session-created.png"},
        )

    def p3():
        text = g.everything()
        for target, reason in (("127.0.0.1", "loopback"), ("169.254.169.254", "link-local")):
            want = f"indigo-net: egress_blocked target={target} resolved={target} reason={reason} connect_attempted=false"
            if want not in text:
                raise RuntimeError("egress guard did not block " + target)
        before = g.last_frame()
        if not before:
            raise RuntimeError("no frame before send")
        before_hash = before["frame_hash"]
        g.type_text("HELLO")
        g.until("draft length 5", lambda: (g.last_frame() or {}).get("draft_len") == "5", 30)
        g.press("send")
        g.until("send complete", lambda: any(re.search(r"indigo-e2e: send seq=\d+ status=200 event_ack=true ciphertext_hides_plaintext=true", l) for l in g.everything().splitlines()), 180)
        send_line = latest_line("indigo-e2e: send seq=")
        if "status=200" not in send_line or "event_ack=true" not in send_line:
            raise RuntimeError("send did not succeed: " + send_line)
        if "ciphertext_hides_plaintext=true" not in send_line:
            raise RuntimeError("ciphertext did not hide plaintext")
        if "outbox_removed=true" not in send_line or "transcript_stored=true" not in send_line:
            raise RuntimeError("outbox/transcript persistence missing on send")
        if "roundtrip_sync_status=200" not in send_line:
            raise RuntimeError("send round-trip sync did not return 200: " + send_line)
        after_hash = field(send_line, "frame_hash")
        if after_hash == before_hash:
            raise RuntimeError("frame_hash did not change after send")
        if not re.search(r"indigo-net: http_request id=\d+ method=PUT path=/_matrix/client/v3/rooms/<redacted>/send/m\.room\.encrypted/<redacted> status=200 body_bytes=\d+ tls=TLSv1\.3", g.everything()):
            raise RuntimeError("send did not go through indigo-net over TLS 1.3")
        g.save_screenshot(os.path.join(SHOTS, "03-message-sent.png"))
        return (
            ["message_sent_tls13", "transcript_frame_changed", "egress_guard_blocks_loopback_linklocal"],
            {"frame_hash_before": before_hash, "frame_hash_after": after_hash,
             "transcript_lines": int(field(send_line, "transcript_lines")),
             "transcript_hash": field(send_line, "transcript_hash"),
             "roundtrip_sync_status": 200,
             "roundtrip_timeline_events": int(field(send_line, "roundtrip_timeline_events") or 0),
             "egress_blocked": ["127.0.0.1", "169.254.169.254"],
             "screenshot": "03-message-sent.png"},
        )

    def p4():
        g.type_text("AB")
        g.until("draft length 2", lambda: (g.last_frame() or {}).get("draft_len") == "2", 30)
        pre = g.last_frame()
        if not pre:
            raise RuntimeError("no frame before lock")
        pre_hash = pre["frame_hash"]
        g.save_screenshot(os.path.join(SHOTS, "04-lock-draft.png"))
        g.lock()
        # Wait for the Open Runtime's own screen-off transition, not only the
        # app's lifecycle event: power.asleep is set before "[open] screen off"
        # is logged, and only then is a following press a screen-on press
        # rather than another pending short press.
        g.until("screen off", lambda: "[open] screen off" in g.everything(), 30)
        g.until("focus lost", lambda: "indigo-e2e: lifecycle=focus_lost" in g.everything(), 30)
        lost = latest_line("indigo-e2e: lifecycle=focus_lost")
        if "draft_intact=true" not in lost or "draft_len=2" not in lost:
            raise RuntimeError("lock did not preserve draft: " + lost)
        g.unlock("0000")
        g.until("screen on", lambda: "[open] screen on" in g.everything(), 30)
        g.until("focus gained", lambda: "indigo-e2e: lifecycle=focus_gained" in g.everything(), 30)
        gained = latest_line("indigo-e2e: lifecycle=focus_gained")
        if "draft_intact=true" not in gained or "draft_len=2" not in gained:
            raise RuntimeError("unlock did not preserve draft: " + gained)
        g.until("frame after unlock", lambda: g.last_frame("after_unlock") is not None, 60)
        post = g.last_frame("after_unlock")
        if post["frame_hash"] != pre_hash:
            raise RuntimeError(f"frame changed across lock ({pre_hash} -> {post['frame_hash']})")
        if post.get("draft_len") != "2":
            raise RuntimeError("draft length after unlock is not 2")
        text_after_unlock = g.everything()
        if "home: power sheet" in text_after_unlock:
            raise RuntimeError("Home power sheet opened during lock/unlock; app lost foreground")
        if text_after_unlock.rfind("[open] screen off") > text_after_unlock.rfind("[open] screen on"):
            raise RuntimeError("screen turned off again after unlock")
        gained_at = text_after_unlock.rfind("indigo-e2e: lifecycle=focus_gained")
        lost_at = text_after_unlock.rfind("indigo-e2e: lifecycle=focus_lost")
        if lost_at > gained_at:
            raise RuntimeError("app lost focus after unlock before typing")
        g.save_screenshot(os.path.join(SHOTS, "05-unlock-draft.png"))
        g.type_text("\b\b")
        g.until("draft cleared", lambda: any("draft_len=0 " in l and "cursor=0 " in l for l in g.frame_lines()), 30)
        return (
            ["lock_unlock_draft_preserved", "frame_hash_stable_across_lock"],
            {"draft_len": 2, "draft_intact": True, "frame_hash_before": pre_hash,
             "frame_hash_after": post["frame_hash"], "same_hash": True,
             "screenshots": ["04-lock-draft.png", "05-unlock-draft.png"]},
        )

    phase("P1", p1)
    phase("P2", p2)
    phase("P3", p3)
    phase("P4", p4)
    g.reboot()
finally:
    conclude()
'''

BOOT2_BODY = r'''
try:
    boot_home_net_core()
    E0 = int(os.environ["INDIGO_E2E_E0"])

    def p5():
        g.wait_for("indigo-e2e: resume_ready", 240)
        text = g.everything()
        m = re.search(r"indigo-e2e: session_restore claimed_epoch=(\d+) stored_before=(\d+) stored_after=(\d+) record_epoch_after=(\d+) no_regression=(true|false)", text)
        if not m:
            raise RuntimeError("session_restore line missing or malformed")
        claimed, before, after, rec, noreg = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(5)
        if noreg != "true":
            raise RuntimeError("epoch regressed across reboot")
        if claimed != E0 or after != E0 or before != E0 - 1:
            raise RuntimeError(f"epoch restore mismatch: claimed={claimed} stored_after={after} stored_before={before} E0={E0}")
        if not re.search(r"indigo-e2e: rollback_rejected rejected=true code=E_STORE_CORRUPT reason=session_rollback", text):
            raise RuntimeError("older session.enc was not rejected as session_rollback")
        if "indigo-e2e: rollback_restored restored=true" not in text:
            raise RuntimeError("session.enc was not restored after rollback test")
        if not re.search(r"indigo-e2e: guard_reclaim same_boot=false pid_live=(true|false) stale=true reason=different_boot reason_from_previous_boot=true", text):
            raise RuntimeError("stale guard lock from boot 1 was not reclaimed")
        if not re.search(r"indigo-e2e: guard_acquire code=ok reclaimed=true pid=\d+", text):
            raise RuntimeError("guard_acquire reclaim log missing")
        frame = g.last_frame("resume")
        if not frame:
            raise RuntimeError("missing resume frame")
        want_digest = transcript_digest(["HELLO"])
        if frame.get("transcript_lines") != "1" or frame.get("transcript_hash") != want_digest:
            raise RuntimeError("boot 1 transcript did not survive reboot")
        if frame.get("status") != "online":
            raise RuntimeError("resumed status is not online")
        return (
            ["session_restored_same_epoch", "no_epoch_regression", "session_rollback_rejected",
             "rollback_restore_ok", "stale_guard_reclaimed", "transcript_loaded_after_reboot"],
            {"epoch_e0": E0, "claimed_epoch": claimed, "stored_epoch_before": before,
             "stored_epoch_after": after, "record_epoch_after": rec, "no_regression": True,
             "rollback_rejected": True, "rollback_code": "E_STORE_CORRUPT",
             "rollback_reason": "session_rollback", "rollback_restored": True,
             "guard_reclaim": "different_boot", "frame_hash": frame["frame_hash"],
             "transcript_lines": 1, "transcript_hash": frame["transcript_hash"]},
        )

    def p6():
        messages = ["ALPHA", "BRAVO", "CHARLIE"]
        for msg in messages:
            before_sends = g.everything().count("indigo-e2e: send seq=")
            g.type_text(msg)
            g.until("draft length " + str(len(msg)), lambda msg=msg: (g.last_frame() or {}).get("draft_len") == str(len(msg)), 30)
            g.press("send")
            g.until("send complete for " + msg, lambda before_sends=before_sends: g.everything().count("indigo-e2e: send seq=") > before_sends, 180)
            line = latest_line("indigo-e2e: send seq=")
            if "status=200" not in line or "event_ack=true" not in line:
                raise RuntimeError("send failed for " + msg + ": " + line)
            if "transcript_stored=true" not in line:
                raise RuntimeError("transcript was not persisted for " + msg)
        final = g.last_frame()
        want_digest = transcript_digest(["HELLO", "ALPHA", "BRAVO", "CHARLIE"])
        if not final:
            raise RuntimeError("missing final frame after sends")
        if final.get("transcript_lines") != "4" or final.get("transcript_hash") != want_digest:
            raise RuntimeError("transcript order/content mismatch before reboot")
        if final.get("draft_len") != "0" or final.get("status") != "online":
            raise RuntimeError("final pre-reboot frame state is not settled")
        g.save_screenshot(os.path.join(SHOTS, "06-stanzas-before-reboot.png"))
        return (
            ["several_messages_sent", "transcript_order_intact_before_reboot"],
            {"messages": len(messages), "transcript_lines": 4, "transcript_hash": want_digest,
             "frame_hash": final["frame_hash"], "screenshot": "06-stanzas-before-reboot.png"},
        )

    phase("P5", p5)
    phase("P6", p6)
    g.reboot()
finally:
    conclude()
'''

BOOT3_BODY = r'''
try:
    boot_home_net_core()
    want_frame = os.environ["INDIGO_E2E_FINAL_FRAME"]
    want_digest = os.environ["INDIGO_E2E_FINAL_TRANSCRIPT"]

    def p6():
        g.wait_for("indigo-e2e: resume_ready", 240)
        frame = g.last_frame("resume")
        if not frame:
            raise RuntimeError("missing resume frame after reboot")
        if frame.get("transcript_lines") != "4":
            raise RuntimeError("transcript lines after reboot: " + str(frame.get("transcript_lines")))
        if frame.get("transcript_hash") != want_digest:
            raise RuntimeError("transcript order/content changed across reboot")
        if frame.get("frame_hash") != want_frame:
            raise RuntimeError(f"frame_hash not stable across reboot ({frame.get('frame_hash')} != {want_frame})")
        if frame.get("draft_len") != "0" or frame.get("status") != "online":
            raise RuntimeError("resumed frame state is not identical")
        g.save_screenshot(os.path.join(SHOTS, "07-resumed-after-reboot.png"))
        return (
            ["transcript_order_intact_after_reboot", "frame_hash_stable_across_reboot"],
            {"transcript_lines": 4, "transcript_hash": frame["transcript_hash"],
             "frame_hash_before_reboot": want_frame, "frame_hash_after_reboot": frame["frame_hash"],
             "same_frame_hash": True, "screenshot_after_reboot": "07-resumed-after-reboot.png"},
        )

    def p7():
        g.press("status")
        g.until("shutdown log", lambda: "indigo-e2e: shutdown " in g.everything(), 90)
        g.wait_for("indigo-e2e: done exit=0", 60)
        g.until("core exited 0", lambda: re.search(r"indigo-core \(pid \d+\) exited with status 0", g.everything()) is not None, 60)
        g.until("net done", lambda: "indigo-net: stage2_cp3=done exit=0" in g.everything(), 60)
        g.until("net exited 0", lambda: re.search(r"indigo-net \(pid \d+\) exited with status 0", g.everything()) is not None, 60)
        line = latest_line("indigo-e2e: shutdown ")
        required = {
            "clean": "true", "store_closed": "true", "fsynced": "true",
            "dir_fsynced": "true", "guard_released": "true", "outbox_pending": "0",
            "disk_plaintext_scan_clean": "true", "hits": "0",
        }
        for key, value in required.items():
            if field(line, key) != value:
                raise RuntimeError(f"shutdown {key}={field(line, key)} (want {value})")
        if field(line, "files_fsynced") != "3":
            raise RuntimeError("expected 3 fsynced state files, got " + field(line, "files_fsynced"))
        g.assert_healthy()
        g.save_log()
        return (
            ["graceful_shutdown", "state_files_fsynced", "disk_plaintext_scan_clean",
             "guard_released", "no_panic_or_restart_loop"],
            {"store_closed": True, "fsynced": True, "files_fsynced": 3,
             "dir_fsynced": True, "guard_released": True, "outbox_pending": 0,
             "disk_plaintext_scan_clean": True, "hits": 0,
             "core_exit": 0, "net_exit": 0},
        )

    phase("P6", p6)
    phase("P7", p7)
finally:
    conclude()
'''

UNTRUSTED_BODY = r'''
try:
    boot_home_net_core()

    def p3_untrusted():
        g.wait_for("indigo-e2e: empty_ready", 90)
        g.press("status")
        g.wait_for("indigo-e2e: session_create_failed stage=login", 180)
        text = g.everything()
        if not re.search(r"indigo-net: http_request_failed path=/_matrix/client/v3/login code=76 detail=", text):
            raise RuntimeError("untrusted CA: net did not reject TLS with code 76")
        if "indigo-net: result=fail exit=76" not in text:
            raise RuntimeError("untrusted CA: net did not exit cleanly with 76")
        if "panicked at" in text:
            raise RuntimeError("untrusted CA: guest log contains a panic")
        if "indigo-e2e: session_create_failed stage=login rejected=true no_panic=true" not in text:
            raise RuntimeError("untrusted CA: core did not fail cleanly")
        g.until("login_failed frame", lambda: g.last_frame("login_failed") is not None, 90)
        frame = g.last_frame("login_failed")
        if not frame or frame.get("status") != "error":
            raise RuntimeError("untrusted CA: error frame missing")
        if frame.get("band_zero") != "true":
            raise RuntimeError("untrusted CA: frame band not clean")
        g.save_screenshot(os.path.join(SHOTS, "03b-untrusted-ca-rejected.png"))
        g.save_log()
        return (
            ["untrusted_ca_rejected", "tls_error_code_76", "no_crash_no_panic"],
            {"untrusted_net_code": 76, "untrusted_net_exit": 76, "untrusted_panic": False,
             "untrusted_frame_hash": frame["frame_hash"], "untrusted_status": "error",
             "untrusted_screenshot": "03b-untrusted-ca-rejected.png"},
        )

    phase("P3", p3_untrusted)
finally:
    conclude()
'''


def viewer_script(boot_label, body):
    header = VIEWER_HEADER.replace("__BOOT_LABEL__", boot_label)
    return header + body


def run_boot_script(name, image, cpio, persist, fresh_disk, body, env_extra, paths):
    guest.stage_image(image, persist, fresh_disk=fresh_disk)
    ev_path = paths["work"] / f"{name}.evidence.json"
    log_path = paths["logs"] / f"{name}-guest.log"
    if ev_path.exists():
        ev_path.unlink()
    if log_path.exists():
        log_path.unlink()
    env = {
        "VIOLET_ARCH": "aarch64",
        "INDIGO_E2E_TOOLS": str(ROOT / "tools/e2e"),
        "INDIGO_E2E_LOG": str(log_path),
        "INDIGO_E2E_EVIDENCE": str(ev_path),
        "INDIGO_E2E_SCREENSHOTS": str(paths["shots"]),
        "INDIGO_E2E_CPIO": str(image / "initfs.cpio"),
    }
    env.update(env_extra)
    rc = guest.run_viewer(persist, cpio, viewer_script(name, body), env=env, retries=4)
    evidence = None
    if ev_path.is_file():
        try:
            evidence = json.loads(ev_path.read_text(encoding="utf-8"))
        except Exception as exc:
            log(f"could not parse evidence for {name}: {exc}")
    return rc, evidence, log_path


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", default=str(Path(os.environ.get("VIOLETOS_DIR", str(ROOT.parent / "violetos"))) / "build/sel4/qemu-aarch64"))
    parser.add_argument("--json", default=str(ROOT / "output/stage3-e2e.json"))
    parser.add_argument("--md", default=str(ROOT / "output/stage3-e2e.md"))
    parser.add_argument("--screenshots", default=str(ROOT / "output/stage3-e2e"))
    parser.add_argument("--logs-dir", default=str(ROOT / "build/e2e/logs"))
    parser.add_argument("--state-dir", default=os.environ.get("TEST_HOMESERVER_STATE", str(DEFAULT_STATE)))
    parser.add_argument("--headless", action="store_true", help="run the scripted QEMU viewer (always headless)")
    parser.add_argument("--no-build", action="store_true", help="never build/package the image")
    args = parser.parse_args()

    image = resolve_image(args.image).resolve()
    violet = Path(os.environ.get("VIOLETOS_DIR", str(image.parents[2]))).resolve()
    os.environ["VIOLETOS_DIR"] = str(violet)
    sys.path.insert(0, str(violet / "tools"))
    sys.path.insert(0, str(violet / "image/packages"))
    sys.path.insert(0, str(violet / "targets/qemu"))

    state = Path(args.state_dir)
    cfg, mapping, ca_path, creds = ensure_test_homeserver(state)
    cpio, provenance_stamp = ensure_e2e_image(image, violet, state, args.no_build)

    work = ROOT / "build/e2e"
    logs = Path(args.logs_dir)
    shots = Path(args.screenshots)
    work.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    shots.mkdir(parents=True, exist_ok=True)
    # Clear previous journey screenshots so stale files never masquerade.
    for old in shots.glob("0*.png"):
        old.unlink()
    paths = {"work": work, "logs": logs, "shots": shots}

    untrusted_proc = None
    untrusted_log = None
    try:
        try:
            untrusted_proc, untrusted_mapping, untrusted_log = start_untrusted_proxy(state, creds, work)
        except Exception as exc:
            fail(f"could not start untrusted CA test server: {exc}")
            return 1

        log("starting the Stage 3 E2E journey (emulator; full 3C/3D stay open)")
        ev_all = {"P1": [], "P2": [], "P3": [], "P4": [], "P5": [], "P6": [], "P7": []}
        evidence_all = {k: {} for k in ev_all}
        errors = []
        log_scans = {}

        def merge_evidence(ev):
            if not ev:
                return
            for pid, entry in ev.get("phases", {}).items():
                if pid not in ev_all:
                    continue
                ev_all[pid].append((entry.get("status", "FAIL"), entry.get("checks", []),
                                   entry.get("evidence", {})))
                for key, value in entry.get("evidence", {}).items():
                    if key in evidence_all[pid] and key not in ("error",):
                        if isinstance(evidence_all[pid][key], list):
                            if isinstance(value, list):
                                evidence_all[pid][key].extend(value)
                            else:
                                evidence_all[pid][key].append(value)
                        else:
                            evidence_all[pid][key] = value
                    else:
                        evidence_all[pid][key] = value
            errors.extend(ev.get("errors", []))

        def scan_boot_log(name, log_path):
            needles = [
                ("canary_message", cfg.get("canary_message", "")),
                ("password", cfg.get("password", "")),
                ("unlock_passphrase", cfg.get("unlock_passphrase", "")),
                ("token_prefix", "syt_"),
                ("authorization_bearer", "Authorization: Bearer"),
                ("bearer_word", "Bearer "),
                ("matrix_org_host", "matrix.org"),
                ("message_plaintext_HELLO", "HELLO"),
                ("message_plaintext_ALPHA", "ALPHA"),
                ("message_plaintext_BRAVO", "BRAVO"),
                ("message_plaintext_CHARLIE", "CHARLIE"),
            ]
            hits = guest.scan_log(log_path, needles) if log_path.is_file() else ["missing_log"]
            log_scans[name] = {"clean": not hits, "hits": hits, "bytes": log_path.stat().st_size if log_path.is_file() else 0}
            if hits:
                errors.append(f"{name}: guest log secret/content scan hits={hits}")

        journey_persist = work / "journey/image"
        log("[P1..P4] boot 1: fresh disk")
        rc1, ev1, log1 = run_boot_script(
            "boot1", image, cpio, journey_persist, True, BOOT1_BODY,
            {"VIOLET_NET_HOSTS": mapping}, paths,
        )
        merge_evidence(ev1)
        scan_boot_log("boot1", log1)
        e0 = None
        if ev1:
            e0 = ev1.get("phases", {}).get("P2", {}).get("evidence", {}).get("epoch_e0")
        if rc1 != guest.EXIT_REBOOT:
            errors.append(f"boot1 did not end with a reboot signal (rc={rc1})")

        if e0 is not None:
            log("[P5..P6] boot 2: resume, rollback guard, several stanzas")
            rc2, ev2, log2 = run_boot_script(
                "boot2", image, cpio, journey_persist, False, BOOT2_BODY,
                {"VIOLET_NET_HOSTS": mapping, "INDIGO_E2E_E0": str(e0)}, paths,
            )
            merge_evidence(ev2)
            scan_boot_log("boot2", log2)
            final_frame = None
            final_digest = None
            if ev2:
                ev6 = ev2.get("phases", {}).get("P6", {}).get("evidence", {})
                final_frame = ev6.get("frame_hash")
                final_digest = ev6.get("transcript_hash")
            if rc2 != guest.EXIT_REBOOT:
                errors.append(f"boot2 did not end with a reboot signal (rc={rc2})")

            if final_frame and final_digest:
                log("[P6..P7] boot 3: resume, frame-hash determinism, clean shutdown")
                rc3, ev3, log3 = run_boot_script(
                    "boot3", image, cpio, journey_persist, False, BOOT3_BODY,
                    {"VIOLET_NET_HOSTS": mapping, "INDIGO_E2E_E0": str(e0),
                     "INDIGO_E2E_FINAL_FRAME": str(final_frame),
                     "INDIGO_E2E_FINAL_TRANSCRIPT": str(final_digest)}, paths,
                )
                merge_evidence(ev3)
                scan_boot_log("boot3", log3)
                if rc3 != 0:
                    errors.append(f"boot3 did not shut down cleanly (rc={rc3})")
            else:
                errors.append("boot2 did not produce the final frame/transcript for boot3")
        else:
            errors.append("boot1 did not record epoch E0; skipping resume/persistence boots")

        log("[P3 untrusted CA] separate fresh boot against an untrusted server cert")
        untrusted_persist = work / "untrusted/image"
        rcu, evu, logu = run_boot_script(
            "untrusted", image, cpio, untrusted_persist, True, UNTRUSTED_BODY,
            {"VIOLET_NET_HOSTS": untrusted_mapping}, paths,
        )
        merge_evidence(evu)
        scan_boot_log("untrusted", logu)
        if rcu != 0:
            errors.append(f"untrusted CA boot failed (rc={rcu})")

        # Aggregate phases P1..P7.
        results = {}
        for pid, name in PHASES:
            entries = ev_all[pid]
            checks = []
            for status, chks, _ in entries:
                checks.extend(chks)
            passed = bool(entries) and all(status == "PASS" for status, _, _ in entries)
            results[pid] = {
                "id": pid,
                "name": name,
                "status": "PASS" if passed else "FAIL",
                "checks": checks,
                "evidence": evidence_all[pid],
            }
        overall_pass = all(results[pid]["status"] == "PASS" for pid, _ in PHASES) and not errors

        # P8 summary output.
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        screenshots = sorted(p.name for p in shots.glob("*.png"))
        built = provenance_stamp or {}
        summary = {
            "stage": "stage3-e2e",
            "timestamp": stamp,
            "result": "PASS" if overall_pass else "FAIL",
            "mode": "emulator (VioletOS AArch64 QEMU)",
            "scope_note": "Emulator journey only; full Gate 3C handset touch/display/frame-budget and Gate 3D (Wi-Fi/WPA3, radio, battery, USB Diagnostics) remain OPEN.",
            "image_label": "violetos/build/sel4/qemu-aarch64",
            "violetos_pin": (ROOT / "violetos-pin.txt").read_text().strip(),
            "violetos_built_commit": built.get("violetos_commit", ""),
            "violetos_built_tree": built.get("violetos_tree", ""),
            "violetos_built_diff_sha256": built.get("violetos_diff_sha256", ""),
            "image_provenance": {
                "indigo_commit": built.get("indigo_commit", ""),
                "indigo_tree": built.get("indigo_tree", ""),
                "indigo_diff_sha256": built.get("indigo_diff_sha256", ""),
                "build_inputs_sha256": built.get("build_inputs_sha256", ""),
                "artifacts": built.get("artifacts", {}),
            },
            "phases": [results[pid] for pid, _ in PHASES],
            "screenshots": screenshots,
            "guest_log_scans": log_scans,
            "errors": errors,
        }
        json_path = Path(args.json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(summary, indent=2, sort_keys=False) + "\n", encoding="utf-8")

        md_lines = [
            "# Stage 3 E2E — emulator journey results",
            "",
            f"- **Result:** {'PASS' if overall_pass else 'FAIL'}",
            f"- **Timestamp:** {stamp}",
            "- **Scope:** VioletOS AArch64 QEMU emulator journey only. Full Gate 3C",
            "  (handset touch, display, frame-budget) and Gate 3D (real Wi-Fi/WPA3,",
            "  radio, battery, USB Diagnostics) remain **OPEN** (see `tools/e2e/hil.md`).",
            f"- **VioletOS pin:** `{summary['violetos_pin']}`",
            f"- **VioletOS built commit:** `{summary['violetos_built_commit']}` (tree `{summary['violetos_built_tree']}`)",
            f"- **Image provenance:** Indigo `{summary['image_provenance']['indigo_commit']}`, inputs `{summary['image_provenance']['build_inputs_sha256']}`",
            f"- **Machine-readable:** `{Path(args.json).name}` (sibling of this file)",
            "",
            "| Phase | What | Result | Evidence |",
            "| --- | --- | --- | --- |",
        ]
        for pid, name in PHASES:
            r = results[pid]
            ev = r["evidence"]
            bits = []
            for key in ("frame_hash", "frame_hash_after", "transcript_hash", "epoch_e0",
                        "transcript_lines", "net_code", "files_fsynced"):
                if key in ev and ev[key] not in (None, "", [], {}):
                    bits.append(f"{key}={ev[key]}")
            ev_txt = ", ".join(bits) if bits else "; ".join(r["checks"][:3])
            md_lines.append(f"| {pid} | {name} | **{r['status']}** | {ev_txt} |")
        md_lines += [
            "",
            "## Checks",
            "",
        ]
        for pid, name in PHASES:
            r = results[pid]
            md_lines.append(f"- **{pid} {name}** — {r['status']}: " + ", ".join(r["checks"]))
        md_lines += [
            "",
            "## Screenshots (real 720x1600 scanout)",
            "",
        ]
        if screenshots:
            for name in screenshots:
                md_lines.append(f"- `{name}`")
        else:
            md_lines.append("- (none captured)")
        if errors:
            md_lines += ["", "## Errors", ""] + [f"- {e}" for e in errors]
        md_path = Path(args.md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        print("")
        print(f"Stage 3 E2E — {'PASS' if overall_pass else 'FAIL'}")
        print(f"{'Phase':<5} {'What':<34} Result")
        for pid, name in PHASES:
            print(f"{pid:<5} {name:<34} {results[pid]['status']}")
        if errors:
            print("Errors:")
            for e in errors:
                print(f"  - {e}")
        print(f"JSON: {json_path}")
        print(f"Markdown: {md_path}")
        print(f"Screenshots: {shots}")
        return 0 if overall_pass else 1
    finally:
        if untrusted_proc is not None:
            untrusted_proc.terminate()
            try:
                untrusted_proc.wait(timeout=3)
            except Exception:
                untrusted_proc.kill()
        if untrusted_log is not None:
            untrusted_log.close()


if __name__ == "__main__":
    sys.exit(main())

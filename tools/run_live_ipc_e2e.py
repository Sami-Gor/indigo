#!/usr/bin/env python3
"""Live-IPC end-to-end emulator journey (VioletOS AArch64 QEMU).

Proves the live UI IPC path across two separate VioletOS processes in the
AArch64 QEMU emulator:

  L1  indigo-core starts, validates the indigo-ui peer identity and publishes
      its initial bounded sanitized ViewModel over /dev/violet/ipc
  L2  indigo-ui (a separate process with a different PID) receives the
      ViewModel, applies it to UI state and renders/presents the frame
  L3  indigo-ui emits one typed SendMessage command and receives its
      correlated ACK from indigo-core
  L4  indigo-ui sends a deliberately oversized UI frame; indigo-core rejects
      it fail-closed (server closed, no state change, no panic) and reports
      the error code back to the UI
  L5  both processes log clean completion and exit 0; serial log has no
      secrets, command body or identity leakage

The image is built with the staged `stage3-live-apps/` manifest pair (mutual
UI IPC grants; `indigo-ui` `caps:` empty) and packages indigo-core-live as
`/apps/indigo-core`, indigo-ui-live as `/apps/indigo-ui`, plus `indigo-net`
as the required boot-image peer for the core manifest. Existing Stage 1/CP/
Stage 3 E2E/3C fixture manifests are untouched.

Scope: emulator journey only. Full Gate 3C (handset touch/display/frame
budget), Gate 3D (Wi-Fi/WPA3, radio, battery, USB Diagnostics) and hardware
validation remain OPEN; see tools/e2e/hil.md.

Exit codes: 0 all phases PASS; 1 any failure (summary still written).
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools/e2e"))
import guest  # noqa: E402

STAMP_NAME = "indigo-image-provenance.json"

PHASES = [
    ("L1", "core starts + publishes initial ViewModel"),
    ("L2", "separate UI process receives + renders ViewModel"),
    ("L3", "typed SendMessage command + ACK"),
    ("L4", "oversized frame rejected fail-closed by core"),
    ("L5", "clean exits + no leaked content"),
]

# Host-side independent serial-log assertions (fail if any marker is missing).
REQUIRED_MARKERS = [
    ("core_started_pid", r"started /apps/indigo-core as pid (\d+)"),
    ("core_start", r"indigo-core-live: start role=core arch=aarch64 capability_net=absent protocol=3"),
    ("core_listening", r"indigo-core-live: listening path=/dev/violet/ipc/listen/indigo-core service=indigo-core"),
    ("core_home_requested", r"indigo-core-live: home_requested=true"),
    ("core_peer_accepted", r"indigo-core-live: peer_accepted identity=indigo-ui ok=true"),
    ("core_initial_view_model", r"indigo-core-live: initial_view_model_published seq=1 updates=1 status=online transcript_lines=1 sanitized=true"),
    ("core_command_received", r"indigo-core-live: command_received request_id=1 type=SendMessage text_len=14 queued=true ack_sent=true handler_pending=0"),
    ("core_command_result", r"indigo-core-live: command_result request_id=1 code=14 fail_closed=true"),
    ("core_malformed_rejected", r"indigo-core-live: malformed_frame_rejected fail_closed=true oversized=true reason=oversized_ui_payload payload_len=16385 max=16384 server_closed=true handler_pending=0 state_unchanged=true"),
    ("core_done", r"indigo-core-live: done exit=0"),
    ("core_exit_0", r"indigo-core \(pid (\d+)\) exited with status 0"),
    ("ui_started_pid", r"started /apps/indigo-ui as pid (\d+)"),
    ("ui_start", r"indigo-ui-live: start role=ui arch=aarch64 capability_net=absent ipc_connect=/dev/violet/ipc/connect/indigo-core"),
    ("ui_connected", r"indigo-ui-live: connected path=/dev/violet/ipc/connect/indigo-core peer=indigo-core ok=true"),
    ("ui_view_model_received", r"indigo-ui-live: view_model_received status=online transcript_lines=1 draft_len=0 banner_present=false sanitized=true"),
    ("ui_frame_rendered", r"indigo-ui-live: frame_rendered frame_hash=[0-9a-f]{16} band_zero=true status=online transcript_lines=1 width=720 height=1600 band_rows=32 presented=true"),
    ("ui_command_sent", r"indigo-ui-live: command_sent request_id=1 type=SendMessage text_len=14 flushed=1 in_flight=1"),
    ("ui_command_ack", r"indigo-ui-live: command_ack request_id=1 in_flight=0 acked=true"),
    ("ui_command_failed", r"indigo-ui-live: command_failed request_id=1 code=14 in_flight=0 fail_closed=true rolled_back=true"),
    ("ui_probe_sent", r"indigo-ui-live: malformed_probe_sent oversized=true request_id=2 payload_len=16385 max=16384"),
    ("ui_probe_rejected", r"indigo-ui-live: malformed_probe_rejected request_id=2 code=2 fail_closed=true in_flight=0"),
    ("ui_done", r"indigo-ui-live: done exit=0"),
    ("ui_exit_0", r"indigo-ui \(pid (\d+)\) exited with status 0"),
]

LOG_SCAN_NEEDLES = [
    ("command_text", "live-ipc proof"),
    ("live_user_id", "@live-ui-proof"),
    ("live_device_id", "LIVEPROOF"),
    ("token_prefix", "syt_"),
    ("authorization_bearer", "Authorization: Bearer"),
    ("bearer_word", "Bearer "),
    ("private_key", "BEGIN PRIVATE KEY"),
]


def log(msg):
    print(f"live-ipc-e2e: {msg}", flush=True)


def fail(msg):
    print(f"live-ipc-e2e: FAIL — {msg}", file=sys.stderr, flush=True)


def xtask_binary():
    """Build and return the workspace xtask executable for provenance checks/builds."""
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


def provenance_check(image, kind, violet):
    """Verify the image provenance stamp with `cargo xtask provenance verify`.

    Returns (ok, static_reason, existing_stamp). Never prints secret data.
    """
    xtask = xtask_binary()
    proc = subprocess.run(
        [xtask, "provenance", "verify", "--kind", kind, "--repo", str(ROOT),
         "--violet", str(violet), "--image", str(image)],
        cwd=str(ROOT), capture_output=True, text=True,
    )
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


def cpio_file(cpio, target):
    """Return the bytes of a newc cpio entry (empty when absent)."""
    at = 0
    while cpio[at : at + 6] == b"070701":
        size = int(cpio[at + 54 : at + 62], 16)
        namesize = int(cpio[at + 94 : at + 102], 16)
        name = cpio[at + 110 : at + 110 + namesize - 1].decode(errors="replace")
        data_at = (at + 110 + namesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        if name == target:
            return cpio[data_at : data_at + size]
        at = (data_at + size + 3) & ~3
    return b""


def parse_manifests(text):
    blocks = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("@"):
            current = line[1:].strip()
            blocks[current] = []
        elif line and current is not None:
            blocks[current].append(line)
    return blocks


def validate_live_image(cpio):
    for app in ("indigo-core", "indigo-ui", "indigo-net"):
        if guest.cpio_file_size(cpio, f"apps/{app}") <= 0:
            return f"initfs.cpio has no apps/{app}"
    manifests = parse_manifests(cpio_file(cpio, "apps/.manifests").decode(errors="replace"))
    core = manifests.get("indigo-core")
    ui = manifests.get("indigo-ui")
    net = manifests.get("indigo-net")
    if core is None or ui is None or net is None:
        return f"initfs.cpio missing live manifests (have {sorted(manifests)})"
    for line in ("ipc: connect indigo-net", "ipc: accept indigo-ui"):
        if line not in core:
            return f"live indigo-core manifest missing {line!r}: {core}"
    if any(line.startswith("caps:") or line.startswith("serve:") for line in core):
        return f"live indigo-core manifest must not request caps/serve: {core}"
    if "ipc: connect indigo-core" not in ui:
        return f"live indigo-ui manifest missing connect grant: {ui}"
    if any(line.startswith("ipc: accept") for line in ui):
        return f"live indigo-ui manifest must not accept peers: {ui}"
    caps = [line for line in ui if line.startswith("caps:")]
    if len(caps) != 1 or caps[0] != "caps:":
        return f"live indigo-ui manifest must have empty caps: {ui}"
    if "ipc: accept indigo-core" not in net:
        return f"indigo-net manifest missing accept grant: {net}"
    if "caps: net" not in net:
        return f"indigo-net manifest missing caps: net: {net}"
    return None


def ensure_live_image(image, violet, no_build):
    cpio_path = image / "initfs.cpio"
    cpio = cpio_path.read_bytes() if cpio_path.is_file() else b""
    problem = validate_live_image(cpio) if cpio else "missing initfs.cpio"
    prov_ok, prov_reason, stamp = provenance_check(image, "stage3-live-ipc", violet)
    if problem is None and prov_ok:
        return cpio, stamp
    reasons = []
    if problem is not None:
        reasons.append(problem)
    if not prov_ok:
        reasons.append(prov_reason)
    reason = "; ".join(reasons)
    if no_build:
        raise SystemExit(
            f"{image} is not a fresh live-IPC image ({reason}); run "
            "cargo xtask build stage3-live-ipc and cargo xtask package stage3-live-ipc"
        )
    log(f"image is stale or not the live-IPC image ({reason}); building and packaging")
    env = os.environ.copy()
    env["VIOLETOS_DIR"] = str(violet)
    env["INDIGO_IMAGE_DIR"] = str(image)
    xtask = xtask_binary()
    subprocess.run([xtask, "build", "stage3-live-ipc"], cwd=str(ROOT), env=env, check=True)
    subprocess.run([xtask, "package", "stage3-live-ipc"], cwd=str(ROOT), env=env, check=True)
    cpio = cpio_path.read_bytes()
    problem = validate_live_image(cpio)
    if problem is not None:
        raise SystemExit(f"packaged image is not a live-IPC image: {problem}")
    prov_ok, prov_reason, stamp = provenance_check(image, "stage3-live-ipc", violet)
    if not prov_ok:
        raise SystemExit(f"packaged image provenance check failed: {prov_reason}")
    return cpio, stamp


VIEWER_HEADER = r'''#!/usr/bin/env python3
import json, os, re, sys, time
sys.path.insert(0, os.environ["INDIGO_LIVE_TOOLS"])
import guest

g = guest.Session(sys.argv[1], log_out=os.environ.get("INDIGO_LIVE_LOG", ""))
ECHO = os.environ["INDIGO_LIVE_EVIDENCE"]
EV = {"journey": "live-ipc", "boot": "live-ipc", "phases": {}, "markers": {}, "errors": []}

def record(pid, checks, evidence, status="PASS"):
    EV["phases"][pid] = {"status": status, "checks": list(checks), "evidence": dict(evidence)}

def phase(pid, fn):
    try:
        checks, evidence = fn()
        record(pid, checks, evidence)
        print("live-ipc-e2e: " + pid + " PASS", file=sys.stderr, flush=True)
    except BaseException as exc:
        EV["errors"].append(pid + ": " + str(exc))
        record(pid, [], {"error": str(exc)}, status="FAIL")
        g.save_log()
        print("live-ipc-e2e: " + pid + " FAIL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)

def latest_line(needle):
    lines = [l for l in g.everything().splitlines() if needle in l]
    if not lines:
        raise RuntimeError("missing log line: " + needle)
    return lines[-1]

def wait_line(needle, timeout=120, marker=None):
    g.wait_for(needle, timeout)
    line = latest_line(needle)
    if marker:
        EV["markers"][marker] = line
    return line

def wait_regex(pattern, what, timeout=120, marker=None):
    rx = re.compile(pattern)
    found = []
    def check():
        for line in g.everything().splitlines():
            if rx.search(line):
                found[:] = [line]
                return True
        return False
    g.until(what, check, timeout)
    if marker:
        EV["markers"][marker] = found[0]
    return found[0]

def require_tokens(line, *tokens):
    for token in tokens:
        if token not in line:
            raise RuntimeError("line missing " + token + ": " + line)

def conclude():
    g.save_log()
    with open(ECHO, "w", encoding="utf-8") as f:
        json.dump(EV, f, indent=2)
'''

JOURNEY_BODY = r'''
try:
    def setup():
        g.boot()
        before = g.home_shown()
        g.launch("indigo-core")
        wait_line("indigo-core-live: start role=core", 90, "core_start")
        wait_line("indigo-core-live: listening path=/dev/violet/ipc/listen/indigo-core service=indigo-core", 90, "core_listening")
        g.until("indigo-core returns Home", lambda: g.home_shown() > before, 90)
        time.sleep(0.15)
        g.launch("indigo-ui")

    try:
        setup()
    except BaseException as exc:
        EV["errors"].append("setup: " + str(exc))
        g.save_log()
        raise SystemExit(1)

    def l1():
        core_pid_line = wait_regex(r"started /apps/indigo-core as pid (\d+)", "indigo-core started as pid", 90, "core_started_pid")
        home_line = wait_line("indigo-core-live: home_requested=true", 30, "core_home_requested")
        peer_line = wait_line("indigo-core-live: peer_accepted identity=indigo-ui ok=true", 120, "core_peer_accepted")
        vm_line = wait_line("indigo-core-live: initial_view_model_published", 180, "core_initial_view_model")
        require_tokens(vm_line, "seq=1", "updates=1", "status=online", "transcript_lines=1", "sanitized=true")
        return (
            ["core_started", "core_listener", "core_returned_home", "peer_identity_ok", "initial_view_model_published"],
            {"core_pid": re.search(r"pid (\d+)", core_pid_line).group(1),
             "home_requested": True, "peer": "indigo-ui",
             "view_model": vm_line},
        )

    def l2():
        ui_pid_line = wait_regex(r"started /apps/indigo-ui as pid (\d+)", "indigo-ui started as pid", 90, "ui_started_pid")
        core_pid = re.search(r"pid (\d+)", EV["markers"]["core_started_pid"]).group(1)
        ui_pid = re.search(r"pid (\d+)", ui_pid_line).group(1)
        if core_pid == ui_pid:
            raise RuntimeError("indigo-core and indigo-ui are the same process pid " + core_pid)
        conn = wait_line("indigo-ui-live: connected path=/dev/violet/ipc/connect/indigo-core peer=indigo-core ok=true", 120, "ui_connected")
        vm = wait_line("indigo-ui-live: view_model_received", 120, "ui_view_model_received")
        require_tokens(vm, "status=online", "transcript_lines=1", "draft_len=0", "banner_present=false", "sanitized=true")
        frame = wait_regex(r"indigo-ui-live: frame_rendered frame_hash=[0-9a-f]{16} band_zero=true status=online transcript_lines=1 width=720 height=1600 band_rows=32 presented=true", "indigo-ui frame rendered", 120, "ui_frame_rendered")
        frame_hash = re.search(r"frame_hash=([0-9a-f]{16})", frame).group(1)
        return (
            ["separate_pids", "ui_connected", "view_model_received", "view_model_applied", "frame_rendered_presented"],
            {"core_pid": core_pid, "ui_pid": ui_pid, "separate_processes": True,
             "frame_hash": frame_hash, "band_zero": True, "rendered": True},
        )

    def l3():
        sent = wait_line("indigo-ui-live: command_sent request_id=1 type=SendMessage text_len=14 flushed=1 in_flight=1", 60, "ui_command_sent")
        recv = wait_line("indigo-core-live: command_received request_id=1 type=SendMessage text_len=14 queued=true ack_sent=true handler_pending=0", 60, "core_command_received")
        ack = wait_line("indigo-ui-live: command_ack request_id=1 in_flight=0 acked=true", 60, "ui_command_ack")
        result = wait_line("indigo-core-live: command_result request_id=1 code=14 fail_closed=true", 60, "core_command_result")
        failed = wait_line("indigo-ui-live: command_failed request_id=1 code=14 in_flight=0 fail_closed=true rolled_back=true", 60, "ui_command_failed")
        return (
            ["typed_sendmessage_emitted", "core_command_received", "correlated_ack_received",
             "send_failure_result_surfaced", "ui_send_failure_rolled_back"],
            {"request_id": 1, "command": "SendMessage", "text_len": 14,
             "ack": True, "result_code": 14, "result_failed": True,
             "rolled_back": True, "ui_after_ack": ack, "ui_after_result": failed},
        )

    def l4():
        sent = wait_line("indigo-ui-live: malformed_probe_sent oversized=true request_id=2 payload_len=16385 max=16384", 60, "ui_probe_sent")
        rej = wait_line("indigo-core-live: malformed_frame_rejected fail_closed=true oversized=true reason=oversized_ui_payload payload_len=16385 max=16384 server_closed=true handler_pending=0 state_unchanged=true", 60, "core_malformed_rejected")
        rejected = wait_line("indigo-ui-live: malformed_probe_rejected request_id=2 code=2 fail_closed=true in_flight=0", 60, "ui_probe_rejected")
        return (
            ["oversized_frame_sent", "core_rejected_fail_closed", "server_closed_state_unchanged", "ui_observed_rejection_code_2"],
            {"request_id": 2, "payload_len": 16385, "max": 16384,
             "rejection_code": 2, "fail_closed": True, "state_unchanged": True},
        )

    def l5():
        ui_done = wait_line("indigo-ui-live: done exit=0", 60, "ui_done")
        core_done = wait_line("indigo-core-live: done exit=0", 60, "core_done")
        core_exit = wait_regex(r"indigo-core \(pid \d+\) exited with status 0", "indigo-core exited 0", 60, "core_exit_0")
        ui_exit = wait_regex(r"indigo-ui \(pid \d+\) exited with status 0", "indigo-ui exited 0", 60, "ui_exit_0")
        g.assert_healthy()
        text = g.everything()
        if "panicked at" in text:
            raise RuntimeError("guest log contains a panic")
        return (
            ["core_done_exit_0", "ui_done_exit_0", "runtime_exit_0_both", "healthy_no_panic"],
            {"core_exit": 0, "ui_exit": 0, "panic": False},
        )

    phase("L1", l1)
    phase("L2", l2)
    phase("L3", l3)
    phase("L4", l4)
    phase("L5", l5)
finally:
    conclude()
'''


def viewer_script():
    return VIEWER_HEADER + JOURNEY_BODY


def scan_log(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    hits = []
    for label, needle in LOG_SCAN_NEEDLES:
        if needle and needle in text:
            hits.append(label)
    return text, hits


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", default=str(Path(os.environ.get("VIOLETOS_DIR", str(ROOT.parent / "violetos"))) / "build/sel4/qemu-aarch64"))
    parser.add_argument("--json", default=str(ROOT / "output/live-ipc-e2e.json"))
    parser.add_argument("--md", default=str(ROOT / "output/live-ipc-e2e.md"))
    parser.add_argument("--logs-dir", default=str(ROOT / "build/e2e/live-ipc-logs"))
    parser.add_argument("--headless", action="store_true", help="run the scripted QEMU viewer (always headless)")
    parser.add_argument("--no-build", action="store_true", help="never build/package the image")
    args = parser.parse_args()

    image = resolve_image(args.image).resolve()
    violet = Path(os.environ.get("VIOLETOS_DIR", str(image.parents[2]))).resolve()
    os.environ["VIOLETOS_DIR"] = str(violet)
    sys.path.insert(0, str(violet / "tools"))
    sys.path.insert(0, str(violet / "image/packages"))
    sys.path.insert(0, str(violet / "targets/qemu"))

    cpio, provenance_stamp = ensure_live_image(image, violet, args.no_build)
    work = ROOT / "build/e2e/live-ipc"
    logs = Path(args.logs_dir)
    work.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    persist = work / "image"
    guest.stage_image(image, persist, fresh_disk=True)
    ev_path = work / "live-ipc.evidence.json"
    log_path = logs / "live-ipc-guest.log"
    for p in (ev_path, log_path):
        if p.exists():
            p.unlink()

    env = {
        "VIOLET_ARCH": "aarch64",
        "INDIGO_LIVE_TOOLS": str(ROOT / "tools/e2e"),
        "INDIGO_LIVE_LOG": str(log_path),
        "INDIGO_LIVE_EVIDENCE": str(ev_path),
        "INDIGO_LIVE_CPIO": str(image / "initfs.cpio"),
    }
    log("starting the live-IPC two-process journey (emulator; full 3C/3D stay open)")
    try:
        rc = guest.run_viewer(persist, cpio, viewer_script(), env=env, retries=4)
    except Exception as exc:
        fail(f"viewer launch failed: {exc}")
        return 1

    evidence = None
    if ev_path.is_file():
        try:
            evidence = json.loads(ev_path.read_text(encoding="utf-8"))
        except Exception as exc:
            fail(f"could not parse evidence: {exc}")
            return 1

    errors = []
    if rc != 0:
        errors.append(f"viewer exited {rc}")
    if evidence is None:
        errors.append("missing evidence file")
    elif evidence.get("errors"):
        errors.extend(evidence["errors"])

    log_text = ""
    log_hits = []
    if log_path.is_file():
        log_text, log_hits = scan_log(log_path)
        if log_hits:
            errors.append(f"guest log scan hits={log_hits}")
    else:
        errors.append("missing guest log")

    markers = {}
    pids = {}
    missing = []
    pid_marker_names = {
        "core_started_pid": "core_started",
        "core_exit_0": "core_exited",
        "ui_started_pid": "ui_started",
        "ui_exit_0": "ui_exited",
    }
    for key, pattern in REQUIRED_MARKERS:
        m = re.search(pattern, log_text)
        if m is None:
            missing.append(key)
        else:
            markers[key] = m.group(0)
            if key in pid_marker_names and m.groups():
                pids[pid_marker_names[key]] = m.group(1)
    if missing:
        errors.append("missing serial markers: " + ", ".join(missing))
    if pids.get("core_started") and pids.get("ui_started"):
        if pids["core_started"] == pids["ui_started"]:
            errors.append("indigo-core and indigo-ui share the same pid")
    for role in ("core", "ui"):
        started = pids.get(role + "_started")
        exited = pids.get(role + "_exited")
        if started and exited and started != exited:
            errors.append(f"{role} exit pid {exited} differs from start pid {started}")
    if "panicked at" in log_text:
        errors.append("guest log contains a panic")
    if "result=fail" in log_text:
        errors.append("guest log contains a result=fail line")

    results = {}
    for pid, name in PHASES:
        entry = (evidence or {}).get("phases", {}).get(pid)
        passed = bool(entry) and entry.get("status") == "PASS"
        results[pid] = {
            "id": pid,
            "name": name,
            "status": "PASS" if passed else "FAIL",
            "checks": entry.get("checks", []) if entry else [],
            "evidence": entry.get("evidence", {}) if entry else {},
        }
    overall_pass = (
        not errors
        and all(results[pid]["status"] == "PASS" for pid, _ in PHASES)
        and not missing
        and not log_hits
    )

    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    built = provenance_stamp or {}
    summary = {
        "stage": "live-ipc-e2e",
        "timestamp": stamp,
        "result": "PASS" if overall_pass else "FAIL",
        "mode": "emulator (VioletOS AArch64 QEMU)",
        "scope_note": "Two-process live IPC emulator journey only; full Gate 3C (handset touch/display/frame-budget), Gate 3D and all hardware validation remain OPEN.",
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
        "processes": pids,
        "markers": markers,
        "guest_log_scans": {"clean": not log_hits, "hits": log_hits, "bytes": len(log_text.encode("utf-8"))},
        "errors": errors,
    }
    json_path = Path(args.json)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(summary, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    md_lines = [
        "# Live-IPC E2E — two-process emulator journey results",
        "",
        f"- **Result:** {'PASS' if overall_pass else 'FAIL'}",
        f"- **Timestamp:** {stamp}",
        "- **Scope:** VioletOS AArch64 QEMU emulator journey only. Full Gate 3C",
        "  (handset touch, display, frame-budget), Gate 3D and all hardware",
        "  validation remain **OPEN** (see `tools/e2e/hil.md`).",
        f"- **VioletOS pin:** `{summary['violetos_pin']}`",
        f"- **VioletOS built commit:** `{summary['violetos_built_commit']}` (tree `{summary['violetos_built_tree']}`)",
        f"- **Image provenance:** Indigo `{summary['image_provenance']['indigo_commit']}`, inputs `{summary['image_provenance']['build_inputs_sha256']}`",
        f"- **Processes:** core pid `{pids.get('core_started', '?')}` (exit pid `{pids.get('core_exited', '?')}`), UI pid `{pids.get('ui_started', '?')}` (exit pid `{pids.get('ui_exited', '?')}`) — two separate processes",
        f"- **Machine-readable:** `{Path(args.json).name}` (sibling of this file)",
        "",
        "| Phase | What | Result | Evidence |",
        "| --- | --- | --- | --- |",
    ]
    for pid, name in PHASES:
        r = results[pid]
        ev = r["evidence"]
        bits = []
        for key in ("core_pid", "ui_pid", "frame_hash", "request_id", "rejection_code"):
            if key in ev and ev[key] not in (None, "", [], {}):
                bits.append(f"{key}={ev[key]}")
        ev_txt = ", ".join(bits) if bits else "; ".join(r["checks"][:3])
        md_lines.append(f"| {pid} | {name} | **{r['status']}** | {ev_txt} |")
    md_lines += ["", "## Serial-log markers (two-process proof)", ""]
    for key, _ in REQUIRED_MARKERS:
        if key in markers:
            md_lines.append(f"- `{key}`: `{markers[key]}`")
        else:
            md_lines.append(f"- `{key}`: **MISSING**")
    md_lines += ["", "## Checks", ""]
    for pid, name in PHASES:
        r = results[pid]
        md_lines.append(f"- **{pid} {name}** — {r['status']}: " + ", ".join(r["checks"]))
    if errors:
        md_lines += ["", "## Errors", ""] + [f"- {e}" for e in errors]
    md_path = Path(args.md)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    print("")
    print(f"Live-IPC E2E — {'PASS' if overall_pass else 'FAIL'}")
    print(f"{'Phase':<5} {'What':<46} Result")
    for pid, name in PHASES:
        print(f"{pid:<5} {name:<46} {results[pid]['status']}")
    if errors:
        print("Errors:")
        for e in errors:
            print(f"  - {e}")
    print(f"JSON: {json_path}")
    print(f"Markdown: {md_path}")
    print(f"Guest log: {log_path}")
    return 0 if overall_pass else 1


if __name__ == "__main__":
    sys.exit(main())

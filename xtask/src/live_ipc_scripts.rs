//! Embedded live-IPC viewer scripts (verbatim from the retired Python runner).

pub(crate) const VIEWER_HEADER: &str = r#####"#!/usr/bin/env python3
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
"#####;

pub(crate) const JOURNEY_BODY: &str = r#####"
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
"#####;

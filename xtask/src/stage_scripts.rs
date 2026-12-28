//! Embedded Python viewer scripts for the xtask stage runners.
//!
//! The viewer source for `cargo xtask probe`, `stage1` and `stage2-cp1`..`cp4`
//! is a verbatim copy of the script literals in the retired root Python runners
//! run_probe.py, run_stage1.py, run_stage2_cp{1..4}.py and
//! tools/e2e/guest.py (`GUEST_VIEWER_PRELUDE`),
//! together with VioletOS `targets/qemu/home_grid.py`'s `VIEWER` helper
//! (pinned violetos-pin.txt). Embedding the scripts means the xtask
//! subcommands do not read the root Python files at runtime.
//!
//! Only the top-level guest wait deadline (the `deadline = time.monotonic() +
//! N` line in the viewer body) is held as `__DEADLINE__` and filled from the
//! per-stage table in runner.rs; `__BOOT__` is filled with the boot number
//! exactly as the Python scripts' `BOOT_SCRIPT.replace("__BOOT__", ...)` does.

pub(crate) const VIEWER: &str = r#####"
import json as _json, os as _os
HOME_ICONS = _json.loads(_os.environ.get("HOME_ICONS", "{}"))
def home_shown():
    """How many times Home has come to the front (it logs each time)."""
    return everything().count("home: shown") + everything().count("home: ready")
def leave_to_home(press=lambda: tap(100, 113), timeout=10):
    """Do `press` (an app's ‹ Home button by default) and wait for Home."""
    n = home_shown()
    press()
    until("back on Home", lambda: home_shown() > n, timeout)
HOME_SCROLL_LIMIT = int(_os.environ.get("HOME_SCROLL_LIMIT", "0"))
_home_scroll = 0
def _drag(y0, y1, settle=0.15):
    import time as _t
    x = 360
    pkt = lambda yy: bytes([9, x >> 4, yy >> 4, ((x & 15) << 4) | (yy & 15), 1, 1])
    for k in range(7):
        _os.write(1, pkt(y0 + (y1 - y0) * k // 6))
        _t.sleep(.03)
    # A cold 32-bit app warmup can stall input for several hundred ms.
    # Keep the finger still across multiple polls before releasing.
    for _ in range(4):
        _t.sleep(.085)
        _os.write(1, pkt(y1))
    _t.sleep(settle)
    _os.write(1, bytes(6))
    _t.sleep(.03)
_settings_at_bottom = False
def settings_open(label):
    global _settings_at_bottom
    import time as _t
    # Geometry of the Faceplate Settings root page, in scanout pixels (ROW_MD = 112, GAP = 48, max_scroll = 1088).
    centers = {"Wi-Fi": 400, "Bluetooth": 512, "Applications": 1008,
               "Phone Link": 1888, "Passcode": 2048, "Date & Time": 2160, "Updates": 2320}
    y = centers[label]
    if y >= 1450:
        if not _settings_at_bottom:
            _drag(1200, 646)
            _drag(1200, 646)
            _t.sleep(0.15)
            _settings_at_bottom = True
        y -= 1068
    elif _settings_at_bottom:
        _drag(450, 1004)
        _drag(450, 1004)
        _t.sleep(0.15)
        _settings_at_bottom = False
    tap(360, y)
_home_opened_app = False
_home_shown_seen = 0
def cancel_home_open():
    """Clear the pending app-open flag when a tile tap did not leave Home."""
    global _home_opened_app
    _home_opened_app = False


def open_icon(name):
    global _home_scroll, _home_opened_app, _home_shown_seen
    if name == "agent":
        import time as _t
        open_icon("settings")
        _t.sleep(1.5)
        tap(360, 936)
        _t.sleep(.6)
        tap(360, 1200)
        return
    if name not in HOME_ICONS:
        fail(f"{name} is not on Home")
    if _home_opened_app:
        # Home preserves its scroll offset when an app closes.
        import time as _t
        until("Home back in front", lambda: home_shown() > _home_shown_seen, 15)
        _t.sleep(.05)
        _home_opened_app = False
    x, y = HOME_ICONS[name]
    # Setup::needed_for returns Ready in QEMU. Stay within the grid's
    # own scroll range even when an optional agent key adds more room.
    wanted = min(HOME_SCROLL_LIMIT, max(0, y - 800))
    # Home's Scroller::moved absorbs gesture::SLOP (10 logical = 20 output px) before scrolling.
    SLOP_PX = 20
    while abs(wanted - _home_scroll) >= 20:
        step = max(-480, min(480, wanted - _home_scroll))
        if step > 0:
            _drag(900, 900 - (step + SLOP_PX))
        else:
            _drag(400, 400 + (-step + SLOP_PX))
        _home_scroll += step
    _home_shown_seen = home_shown()
    _home_opened_app = True
    tap(x, y - _home_scroll)
"#####;

pub(crate) const GUEST_VIEWER_PRELUDE: &str = r#####"#!/usr/bin/env python3
import json, mmap, os, re, struct, sys, time
ram = open(sys.argv[1], "r+b")
log = mmap.mmap(ram.fileno(), 0x10000, offset=0x49220000 - 0x40000000)
LOG_OUT = os.environ.get("__LOG_ENV__", "")

def text():
    n = struct.unpack_from("<I", log, 4)[0]
    data = bytes(log[8:4096])
    if n <= len(data):
        return data[:n].decode(errors="replace")
    s = n % len(data)
    return (data[s:] + data[:s]).decode(errors="replace")
seen = ""
def everything():
    global seen
    t = text()
    for k in range(min(len(seen), len(t)), 0, -1):
        if seen.endswith(t[:k]):
            seen += t[k:]
            return seen
    seen += t
    return seen
def fail(why):
    print("__FAIL_PREFIX__", why, "\n--- log tail ---\n" + everything()[-__TAIL__:], file=sys.stderr)
    if LOG_OUT:
        open(LOG_OUT, "w", encoding="utf-8").write(everything())
    sys.exit(1)
def until(what, check, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    fail(what)
def tap(x, y):
    os.write(1, bytes([9, x >> 4, y >> 4, ((x & 15) << 4) | (y & 15), 1, 1]) + bytes(6))
    time.sleep(.10)

until("Open Runtime ready", lambda: "[open] ready" in everything(), 120)
until("Home shows", lambda: "home: shown" in everything(), 120)
time.sleep(1.0)
"#####;

pub(crate) fn viewer_prelude(fail_prefix: &str, log_env: &str, tail: u32) -> String {
    GUEST_VIEWER_PRELUDE
        .replace("__LOG_ENV__", log_env)
        .replace("__FAIL_PREFIX__", fail_prefix)
        .replace("__TAIL__", &tail.to_string())
}

fn with_deadline(body: &str, deadline_secs: u32) -> String {
    body.replace("__DEADLINE__", &deadline_secs.to_string())
}

fn with_boot_and_deadline(body: &str, boot: u32, deadline_secs: u32) -> String {
    with_deadline(body, deadline_secs).replace("__BOOT__", &boot.to_string())
}

const PROBE_BODY: &str = r#####"#!/usr/bin/env python3
import json, mmap, os, re, struct, sys, time
ram = open(sys.argv[1], "r+b")
log = mmap.mmap(ram.fileno(), 0x10000, offset=0x49220000 - 0x40000000)
LOG_OUT = os.environ.get("INDIGO_PROBE_LOG", "")

def text():
    n = struct.unpack_from("<I", log, 4)[0]
    data = bytes(log[8:4096])
    if n <= len(data):
        return data[:n].decode(errors="replace")
    s = n % len(data)
    return (data[s:] + data[:s]).decode(errors="replace")
seen = ""
def everything():
    global seen
    t = text()
    for k in range(min(len(seen), len(t)), 0, -1):
        if seen.endswith(t[:k]):
            seen += t[k:]
            return seen
    seen += t
    return seen
def fail(why):
    print("indigo probe test failed:", why, "\n--- log tail ---\n" + everything()[-6000:], file=sys.stderr)
    if LOG_OUT:
        open(LOG_OUT, "w").write(everything())
    sys.exit(1)
def until(what, check, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    fail(what)
def tap(x, y):
    os.write(1, bytes([9, x >> 4, y >> 4, ((x & 15) << 4) | (y & 15), 1, 1]) + bytes(6))
    time.sleep(.10)

until("Open Runtime ready", lambda: "[open] ready" in everything(), 120)
until("Home shows", lambda: "home: shown" in everything(), 120)
time.sleep(1.0)
start = len(everything())
open_icon("indigo-probe")
until("indigo-probe starts", lambda: "indigo-probe: stage=start" in everything()[start:], 30)
deadline = time.monotonic() + __DEADLINE__
while time.monotonic() < deadline:
    out = everything()[start:]
    if "indigo-probe: done exit=0" in out or "indigo-probe: stage=" in out and "result=fail" in out:
        break
    time.sleep(0.05)
time.sleep(0.5)
out = everything()[start:]
if LOG_OUT:
    open(LOG_OUT, "w", encoding="utf-8").write(everything())
for line in out.splitlines():
    if any(k in line for k in ("indigo-probe", "entropy:", "unsupported", "policy:", "may not use")):
        print("GUEST: " + line, file=sys.stderr)
if "result=fail" in out:
    m = re.search(r"indigo-probe: stage=(\S+) result=fail exit=(\d+) detail=(.*)", out)
    fail("probe failed: " + (m.group(0) if m else "unknown"))
if "indigo-probe: done exit=0" not in out:
    fail("probe did not finish within 180 s")
until("indigo-probe exits with status 0",
      lambda: re.search(r"indigo-probe \(pid \d+\) exited with status 0", everything()[start:]), 15)
required = [
    "indigo-probe: stage=getrandom result=ok",
    "indigo-probe: stage=dns result=ok",
    "indigo-probe: stage=tcp result=ok",
    "indigo-probe: stage=tls result=ok version=TLSv1.3",
    "indigo-probe: stage=http result=ok status=200 path=/_matrix/client/versions",
    "indigo-probe: done exit=0",
]
for line in required:
    if line not in out:
        fail(f"missing expected line {line!r}")
print("indigo-probe: passed in guest (getrandom, DNS, TCP, TLS 1.3, HTTP 200)", file=sys.stderr)
"#####;

pub(crate) fn probe_script(deadline_secs: u32) -> String {
    with_deadline(PROBE_BODY, deadline_secs)
}

const STAGE1_BODY: &str = r#####"
# Start indigo-net first# Start indigo-net first (Cap::Net). It listens, then asks the runtime to go
# Home so the script can launch indigo-core from Home.
n = home_shown()
start = len(everything())
open_icon("indigo-net")
until("indigo-net listens on IPC", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in everything()[start:], 30)
until("indigo-net returned Home", lambda: home_shown() > n, 30)
time.sleep(.1)
open_icon("indigo-core")

deadline = time.monotonic() + __DEADLINE__
while time.monotonic() < deadline:
    out = everything()[start:]
    if ("indigo-core: done exit=0" in out and "indigo-net: done exit=0" in out) or "indigo-core: result=fail" in out or "indigo-net: result=fail" in out:
        break
    time.sleep(0.05)
time.sleep(0.5)
out = everything()[start:]
if LOG_OUT:
    open(LOG_OUT, "w", encoding="utf-8").write(everything())
for line in out.splitlines():
    if "indigo-" in line or "egress" in line or "may not use" in line or "ipc: refused" in line:
        print("GUEST: " + line, file=sys.stderr)
required = [
    "indigo-core: network_denied=true tcp_errno=13 udp_errno=13 tcp6_errno=13 udp6_errno=13 expected=EACCES",
    "indigo-core: ipc_connected=true path=/dev/violet/ipc/connect/indigo-net peer=indigo-net cap_net=false",
    "indigo-net: egress_guard_selftest blocked=14 loopback=blocked private=blocked linklocal=blocked public_allowed=true standin_allowed=true",
    "indigo-net: egress_blocked target=127.0.0.1 resolved=127.0.0.1 reason=loopback connect_attempted=false",
    "indigo-net: egress_blocked target=10.0.0.1 resolved=10.0.0.1 reason=private connect_attempted=false",
    "indigo-net: egress_blocked target=169.254.169.254 resolved=169.254.169.254 reason=link-local connect_attempted=false",
    "indigo-net: egress_blocked target=localhost resolved=127.0.0.1 reason=loopback connect_attempted=false",
    "indigo-net: peer=indigo-core identity=ok",
    "indigo-net: done exit=0",
    "indigo-core: done exit=0",
]
for line in required:
    if line not in out:
        fail(f"missing expected line {line!r}")
if not re.search(r"indigo-net: proxy status=200 path=/_matrix/client/versions host=matrix\.org body_bytes=\d+ tls=TLSv1\.3 peer=\S+ egress_check=passed", out):
    fail("indigo-net did not proxy /_matrix/client/versions with TLS 1.3")
if not re.search(r"indigo-core: ipc_response status=200 path=/_matrix/client/versions body_bytes=\d+ has_versions=true zeroized=true", out):
    fail("indigo-core did not receive a bounded status=200 has_versions response with zeroization")
until("indigo-core exits 0", lambda: re.search(r"indigo-core \(pid \d+\) exited with status 0", everything()[start:]), 20)
until("indigo-net exits 0", lambda: re.search(r"indigo-net \(pid \d+\) exited with status 0", everything()[start:]), 20)
print("indigo stage1: passed in guest (network-denied core <-> net worker over IPC, egress guard, TLS 1.3 proxy, zeroized response)", file=sys.stderr)
"#####;

pub(crate) fn stage1_script(deadline_secs: u32) -> String {
    let mut script = viewer_prelude("indigo stage1 test failed:", "INDIGO_STAGE1_LOG", 8000);
    script.push_str(&with_deadline(STAGE1_BODY, deadline_secs));
    script
}

const CP1_BODY: &str = r#####"

n = home_shown()
start = len(everything())
open_icon("indigo-net")
until("indigo-net listens on IPC", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in everything()[start:], 30)
until("indigo-net returned Home", lambda: home_shown() > n, 30)
time.sleep(.1)
open_icon("indigo-core")

deadline = time.monotonic() + __DEADLINE__
while time.monotonic() < deadline:
    out = everything()[start:]
    if ("indigo-core: stage2_cp1=done exit=0" in out and "indigo-net: stage2_cp1=done exit=0" in out) or "indigo-core: result=fail" in out or "indigo-net: result=fail" in out:
        break
    time.sleep(0.05)
time.sleep(0.5)
out = everything()[start:]
if LOG_OUT:
    open(LOG_OUT, "w", encoding="utf-8").write(everything())
for line in out.splitlines():
    if "indigo-" in line or "egress" in line or "may not use" in line or "ipc: refused" in line:
        print("GUEST: " + line, file=sys.stderr)
required = [
    "indigo-core: network_denied=true tcp_errno=13 udp_errno=13 tcp6_errno=13 udp6_errno=13 expected=EACCES",
    "indigo-core: protocol_v3 max_frame_payload=16384 max_chunk_data=16364 version=3",
    "indigo-net: protocol_v3 max_frame_payload=16384 max_chunk_data=16364 version=3",
    "indigo-core: ipc_connected=true path=/dev/violet/ipc/connect/indigo-net peer=indigo-net cap_net=false",
    "indigo-net: peer=indigo-core identity=ok",
    "indigo-net: egress_guard_selftest blocked=14 loopback=blocked private=blocked linklocal=blocked public_allowed=true standin_allowed=true",
    "indigo-core: full_duplex true ping_sent=8 pong_recv=8 ping_recv=4 pong_sent=4 sync_batch_recv=1 sync_batch_bytes=20000 sync_batch_body_ok=true sync_ack_sent=true sync_stop_sent=true concurrent_rw=true",
    "indigo-net: full_duplex true ping_recv=8 pong_sent=8 ping_sent=4 pong_recv=4 sync_batch_sent=1 sync_batch_bytes=20000 sync_batch_chunks=2 sync_ack_recv=true sync_stop_recv=true concurrent_rw=true",
    "indigo-core: stage2_cp1=done exit=0",
    "indigo-net: stage2_cp1=done exit=0",
]
for line in required:
    if line not in out:
        fail(f"missing expected line {line!r}")
if not re.search(
    r"indigo-core: olm_in_memory identity_created=true ed25519_present=true curve25519_present=true one_time_keys_created=\d+ outgoing_requests=[1-9]\d* outgoing_has_keys_upload=true outgoing_bounded=true sign_verified=true tampered_rejected=true olm_roundtrip_ok=true megolm_roundtrip_ok=true ciphertext_hides_plaintext=true canary_zeroized=true debug_redacted=true zeroized=true",
    out,
):
    fail("indigo-core in-memory OlmMachine probe line missing or failed")
until("indigo-core exits 0", lambda: re.search(r"indigo-core \(pid \d+\) exited with status 0", everything()[start:]), 20)
until("indigo-net exits 0", lambda: re.search(r"indigo-net \(pid \d+\) exited with status 0", everything()[start:]), 20)
print("indigo stage2 cp1: passed in guest (network-denied core, in-memory OlmMachine, full-duplex v2 IPC PING/PONG + multi-chunk SYNC_BATCH)", file=sys.stderr)
"#####;

pub(crate) fn cp1_script(deadline_secs: u32) -> String {
    let mut script = viewer_prelude("indigo stage2 cp1 test failed:", "INDIGO_CP1_LOG", 8000);
    script.push_str(&with_deadline(CP1_BODY, deadline_secs));
    script
}

const CP2_COMMON_BODY: &str = r#####"
start = len(everything())
open_icon("indigo-core")
"#####;

const CP2_BOOT_BODY: &str = r#####"
BOOT = __BOOT__
deadline = time.monotonic() + __DEADLINE__
while time.monotonic() < deadline:
    out = everything()[start:]
    if ("indigo-core: stage2_cp2_boot%d=done exit=0" % BOOT) in out or "indigo-core: result=fail" in out:
        break
    time.sleep(0.05)
time.sleep(0.5)
out = everything()[start:]
if LOG_OUT:
    open(LOG_OUT, "w", encoding="utf-8").write(everything())
for line in out.splitlines():
    if "indigo-" in line:
        print("GUEST: " + line, file=sys.stderr)

def need(line):
    if line not in out:
        fail("missing expected line %r" % line)

def rematch(pattern, what):
    if not re.search(pattern, out):
        fail("missing pattern %s: %s" % (what, pattern))

need("indigo-core: stage2_cp2=start boot=%d arch=aarch64 capability_net=absent network_requests=0" % BOOT)
need("indigo-core: network_denied=true tcp_errno=13 udp_errno=13 tcp6_errno=13 udp6_errno=13 expected=EACCES")
rematch(r"indigo-core: passphrase_source=test-file passphrase_len=\d+", "passphrase")
rematch(r"indigo-core: guest_memory phase=before_store self_kib=\d+", "mem before")
rematch(r"indigo-core: guest_memory phase=after_store self_kib=\d+", "mem after")

if BOOT == 1:
    need("indigo-core: guard_acquire code=ok source=fresh tmp_marker_existed_before=false")
    need("indigo-core: store_open=ok")
    need("indigo-core: identity_present ed25519=true curve25519=true identity_hash_redacted=true")
    need("indigo-core: store_init=ok counter=0 outbound_session=true")
    need("indigo-core: session_create_restore files=2 fields_match=true token_match=true identity_match=true token_redacted=true")
    rematch(r"indigo-core: disk_plaintext_scan clean=true files_scanned=\d+ bytes_scanned=\d+ hits=0", "disk scan")
    need("indigo-core: wrong_passphrase_store rejected=true code=E_STORE_UNLOCK reason=wrong_passphrase_or_tampered_cipher")
    need("indigo-core: wrong_passphrase_session rejected=true code=E_STORE_UNLOCK")
    need("indigo-core: tampered_session rejected=true code=E_STORE_UNLOCK")
    need("indigo-core: missing_session rejected=true code=E_STORE_MISSING")
    need("indigo-core: guard_release code=ok")
    need("indigo-core: crash_writer_start tmp_marker_existed_before=true")
    saw_resume = [0]
    for idx in range(1, 6):
        m = re.search(r"indigo-core: crash_kill idx=%d killed=true signal=9 wait_committed=(\d+) kill_delay_ms=\d+ phase_at_kill=(begin|committed) iter_at_kill=(\d+) elapsed_ms=(\d+)" % idx, out)
        if not m:
            fail("missing crash_kill idx=%d" % idx)
        wait_committed = int(m.group(1)); phase = m.group(2); iter_kill = int(m.group(3))
        if wait_committed < 1:
            fail("wait_committed < 1 idx=%d" % idx)
        need("indigo-core: crash_guard idx=%d same_boot=true pid_live=false pid_dead=true stale=true reason=same_boot_dead" % idx)
        need("indigo-core: crash_reclaim idx=%d code=ok cleanup_used=true" % idx)
        r = re.search(r"indigo-core: crash_recover idx=%d store_open=ok db_integrity=ok counter=(\d+) identity_match=true megolm_usable=true files_scanned=\d+ bytes_scanned=\d+ disk_plaintext_hits=0 elapsed_ms=\d+" % idx, out)
        if not r:
            fail("missing crash_recover idx=%d" % idx)
        recovered = int(r.group(1))
        lo = iter_kill if phase == "committed" else max(0, iter_kill - 1)
        hi = iter_kill + 2  # kill races one in-flight commit at most
        if not (lo <= recovered <= hi):
            fail("recovered counter %d out of expected range [%d,%d] for idx=%d phase=%s iter=%d" % (recovered, lo, hi, idx, phase, iter_kill))
        need("indigo-core: crash_guard_released idx=%d code=ok" % idx)
    need("indigo-core: token_zeroized=true")
    rematch(r"indigo-core: final_guard_held=true pid=\d+ start_ms=\d+", "final guard")
    rematch(r"indigo-core: boot1_final_verify counter=\d+ identity_match=true megolm_usable=true", "final verify")
    for rel in ["session-key.enc", "session.enc", "guard.lock/record"]:
        rematch(r"indigo-core: boot1_file rel=%s size=\d+ sha256=[0-9a-f]{64}" % re.escape(rel), "digest " + rel)
    rematch(r"indigo-core: boot1_file rel=crypto/matrix-sdk-crypto\.sqlite3 size=\d+ sha256=[0-9a-f]{64}", "digest db")
    rematch(r"indigo-core: boot1_file_summary count=\d+ total_bytes=\d+", "digest summary")
    need("indigo-core: stage2_cp2_boot1=done exit=0")
else:
    need("indigo-core: boot2_tmp_state boot_marker_present_before=false progress_present_before=false")
    rematch(r"indigo-core: boot2_pre_file rel=session\.enc size=\d+ sha256=[0-9a-f]{64}", "boot2 pre session")
    rematch(r"indigo-core: boot2_pre_file rel=crypto/matrix-sdk-crypto\.sqlite3 size=\d+ sha256=[0-9a-f]{64}", "boot2 pre db")
    rematch(r"indigo-core: boot2_stale_lock same_boot=false pid_live=(true|false) stale=true reason=different_boot reason_from_previous_boot=true boot_marker_created=true boot_marker_existed_before=false pid=\d+ start_ms=\d+", "boot2 stale lock")
    need("indigo-core: boot2_guard_reclaim code=ok cleanup_used=true stale_boot_reclaimed=true")
    need("indigo-core: boot2_store_open=ok")
    rematch(r"indigo-core: boot2_verify store_open=ok session_restore=ok identity_match=true ed25519=true curve25519=true counter=[1-9]\d* megolm_usable=true files_scanned=\d+ bytes_scanned=\d+ disk_plaintext_hits=0 token_zeroized=true", "boot2 verify")
    need("indigo-core: boot2_guard_release code=ok")
    need("indigo-core: stage2_cp2_boot2=done exit=0")
until("indigo-core exits 0", lambda: re.search(r"indigo-core \(pid \d+\) exited with status 0", everything()[start:]), 20)
print("indigo stage2 cp2 boot %d: passed in guest" % BOOT, file=sys.stderr)
"#####;

pub(crate) fn cp2_script(boot: u32, deadline_secs: u32) -> String {
    let mut script = viewer_prelude("indigo stage2 cp2 test failed:", "INDIGO_CP2_LOG", 12000);
    script.push_str(CP2_COMMON_BODY);
    script.push_str(&with_boot_and_deadline(CP2_BOOT_BODY, boot, deadline_secs));
    script
}

const CP3_COMMON_BODY: &str = r#####"
start = len(everything())
n_before = home_shown()
open_icon("indigo-net")
until("indigo-net listens on IPC", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in everything()[start:], 30)
until("indigo-net returned Home", lambda: home_shown() > n_before, 30)
time.sleep(0.1)
open_icon("indigo-core")
"#####;

const CP3_BOOT_BODY: &str = r#####"
BOOT = __BOOT__
deadline = time.monotonic() + __DEADLINE__
while time.monotonic() < deadline:
    out = everything()[start:]
    if ("indigo-core: stage2_cp3_boot%d=done exit=0" % BOOT) in out or "indigo-core: result=fail" in out or "indigo-net: result=fail" in out:
        break
    time.sleep(0.05)
time.sleep(0.5)
out = everything()[start:]
if LOG_OUT:
    open(LOG_OUT, "w", encoding="utf-8").write(everything())
for line in out.splitlines():
    if "indigo-" in line:
        print("GUEST: " + line, file=sys.stderr)

def need(line):
    if line not in out:
        fail("missing expected line %r" % line)

def rematch(pattern, what):
    if not re.search(pattern, out):
        fail("missing pattern %s: %s" % (what, pattern))

need("indigo-core: stage2_cp3=start boot=%d arch=aarch64 capability_net=absent" % BOOT)
need("indigo-core: network_denied=true tcp_errno=13 udp_errno=13 tcp6_errno=13 udp6_errno=13 expected=EACCES")
need("indigo-net: stage2_cp3=start arch=aarch64 capability_net=present ipc_listen=/dev/violet/ipc/listen/indigo-net")
rematch(r"indigo-net: cp3_config homeserver_host=indigo-hs\.test host_is_matrix_org=false custom_ca=true", "net cp3 config")
need("indigo-net: peer=indigo-core identity=ok")
need("indigo-core: test_config loaded host_ok=true host_is_matrix_org=false credentials_redacted=true")
need("indigo-core: ipc_connected=true path=/dev/violet/ipc/connect/indigo-net peer=indigo-net cap_net=false")
rematch(r"indigo-core: guest_memory phase=before_store self_kib=\d+", "mem before")
rematch(r"indigo-core: guest_memory phase=after_store self_kib=\d+", "mem after")
need("indigo-net: stage2_cp3=done exit=0")

if BOOT == 1:
    rematch(r"indigo-core: login status=200 user_id_present=true device_id_present=true access_token_len=\d+ response_zeroized=true", "login")
    need("indigo-core: guard_acquire code=ok tmp_marker_existed_before=false")
    rematch(r"indigo-core: passphrase_source=test-config passphrase_len=\d+", "passphrase")
    rematch(r"indigo-core: store_open=ok ", "store open")
    need("indigo-core: identity_present ed25519=true curve25519=true identity_hash_redacted=true")
    need("indigo-core: session_persist files=2 fields_match=true token_match=true identity_match=true token_redacted=true")
    rematch(r"indigo-core: device_keys_upload requests=[1-9]\d* status_200=[1-9]\d* one_time_keys_created=\d+ one_time_keys_uploaded=\d+ one_time_keys_cleared=true", "device keys upload")
    need("indigo-core: megolm_ratchet_ready outbound_session=true counter=1 ciphertext_hides_plaintext=true")
    rematch(r"indigo-core: disk_plaintext_scan clean=true files_scanned=\d+ bytes_scanned=\d+ hits=0", "disk scan")
    need("indigo-core: stage2_cp3_boot1=done exit=0")
    rematch(r"indigo-net: http_request id=\d+ method=POST path=/_matrix/client/v3/login status=200 body_bytes=\d+ tls=TLSv1\.3", "net login request")
    rematch(r"indigo-net: http_request id=\d+ method=POST path=/_matrix/client/v3/keys/upload status=200 body_bytes=\d+ tls=TLSv1\.3", "net keys upload request")
else:
    rematch(r"indigo-core: boot2_stale_lock same_boot=false pid_live=(true|false) stale=true reason=different_boot reason_from_previous_boot=true pid=\d+ start_ms=\d+", "boot2 stale lock")
    rematch(r"indigo-core: boot2_guard_reclaim code=ok cleanup_used=true new_pid=\d+", "boot2 guard reclaim")
    need("indigo-core: session_restore files=2 fields_match=true token_redacted=true")
    need("indigo-core: whoami status=200 user_match=true device_match=true response_zeroized=true")
    need("indigo-core: wrong_passphrase_session rejected=true code=E_STORE_UNLOCK")
    need("indigo-core: wrong_passphrase_store rejected=true code=E_STORE_UNLOCK")
    need("indigo-core: boot2_store_open=ok")
    rematch(r"indigo-core: boot2_verify store_open=ok session_restore=ok whoami_match=true identity_match=true ed25519=true curve25519=true counter=1 megolm_same=true megolm_usable=true files_scanned=\d+ bytes_scanned=\d+ disk_plaintext_hits=0 token_zeroized=true", "boot2 verify")
    need("indigo-core: boot2_guard_release code=ok")
    need("indigo-core: stage2_cp3_boot2=done exit=0")
    rematch(r"indigo-net: http_request id=\d+ method=GET path=/_matrix/client/v3/account/whoami status=200 body_bytes=\d+ tls=TLSv1\.3", "net whoami request")
until("indigo-core exits 0", lambda: re.search(r"indigo-core \(pid \d+\) exited with status 0", everything()[start:]), 20)
until("indigo-net exits 0", lambda: re.search(r"indigo-net \(pid \d+\) exited with status 0", everything()[start:]), 20)
print("indigo stage2 cp3 boot %d: passed in guest" % BOOT, file=sys.stderr)
"#####;

pub(crate) fn cp3_script(boot: u32, deadline_secs: u32) -> String {
    let mut script = viewer_prelude("indigo stage2 cp3 test failed:", "INDIGO_CP3_LOG", 12000);
    script.push_str(CP3_COMMON_BODY);
    script.push_str(&with_boot_and_deadline(CP3_BOOT_BODY, boot, deadline_secs));
    script
}

const CP4_COMMON_BODY: &str = r#####"
start = len(everything())
n_before = home_shown()
open_icon("indigo-net")
until("indigo-net listens on IPC", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in everything()[start:], 30)
until("indigo-net returned Home", lambda: home_shown() > n_before, 30)
time.sleep(0.1)
open_icon("indigo-core")
"#####;

const CP4_BOOT_BODY: &str = r#####"
BOOT = __BOOT__
deadline = time.monotonic() + __DEADLINE__
while time.monotonic() < deadline:
    out = everything()[start:]
    if ("indigo-core: stage2_cp4_boot%d=done exit=0" % BOOT) in out or "indigo-core: result=fail" in out or "indigo-net: result=fail" in out:
        break
    time.sleep(0.05)
time.sleep(0.5)
out = everything()[start:]
if LOG_OUT:
    open(LOG_OUT, "w", encoding="utf-8").write(everything())
for line in out.splitlines():
    if "indigo-" in line:
        print("GUEST: " + line, file=sys.stderr)

def need(line):
    if line not in out:
        fail("missing expected line %r" % line)

def rematch(pattern, what):
    if not re.search(pattern, out):
        fail("missing pattern %s: %s" % (what, pattern))

need("indigo-core: stage2_cp4=start boot=%d arch=aarch64 capability_net=absent" % BOOT)
need("indigo-core: network_denied=true tcp_errno=13 udp_errno=13 tcp6_errno=13 udp6_errno=13 expected=EACCES")
need("indigo-net: stage2_cp3=start arch=aarch64 capability_net=present ipc_listen=/dev/violet/ipc/listen/indigo-net")
rematch(r"indigo-net: cp3_config homeserver_host=indigo-hs\.test host_is_matrix_org=false custom_ca=true", "net cp4 config")
need("indigo-net: peer=indigo-core identity=ok")
need("indigo-core: test_config loaded host_ok=true host_is_matrix_org=false credentials_redacted=true")
need("indigo-core: ipc_connected=true path=/dev/violet/ipc/connect/indigo-net peer=indigo-net cap_net=false")
rematch(r"indigo-core: guest_memory phase=before_store self_kib=\d+", "mem before")
rematch(r"indigo-core: guest_memory phase=after_store self_kib=\d+", "mem after")
need("indigo-net: stage2_cp3=done exit=0")

if BOOT == 1:
    rematch(r"indigo-core: cp4_login status=200 user_id_present=true device_id_present=true access_token_len=\d+ response_zeroized=true", "login")
    rematch(r"indigo-core: guard_acquire code=ok pid=\d+ start_ms=\d+", "guard acquire")
    rematch(r"indigo-core: passphrase_source=test-config passphrase_len=\d+", "passphrase")
    rematch(r"indigo-core: store_open=ok ", "store open")
    need("indigo-core: identity_present ed25519=true curve25519=true identity_hash_redacted=true")
    need("indigo-core: session_persist files=2 fields_match=true identity_match=true token_redacted=true")
    rematch(r"indigo-core: cp4_keys_upload requests=[1-9]\d* status_200=[1-9]\d* one_time_keys_created=\d+ one_time_keys_uploaded=\d+", "device keys upload")
    rematch(r"indigo-core: sync_initial status=200 next_batch_present=true next_batch_len=\d+ joined_rooms=\d+ timeline_events=\d+ to_device_events=\d+ device_changed=\d+ device_left=\d+", "sync initial")
    rematch(r"indigo-core: sync_processed to_device_processed=\d+ room_keys_received=\d+ decrypted_events=\d+ unable_to_decrypt=\d+", "sync processed")
    rematch(r"indigo-core: sync_incremental status=200 since_used=true next_batch_present=true next_batch_len=\d+ to_device_events=\d+ device_changed=\d+ processed_to_device=\d+", "sync incremental")
    rematch(r"indigo-core: keys_query status=200 tls=TLSv1\.3 device_keys_present=true device_trust=verified cross_signing_complete=false", "keys query")
    need("indigo-core: sas_verified emoji_match=true decimals_match=true explicit_confirm=true state_verified=true trust_verified=true")
    need("indigo-core: sas_mismatch_aborted mismatch_detected=true aborted_to_unverified=true trust_unverified=true")
    need("indigo-core: trust_persisted verification_record_stored=true device_marked_verified=true trust_after=verified")
    rematch(r"indigo-core: disk_plaintext_scan clean=true files_scanned=\d+ bytes_scanned=\d+ hits=0", "disk scan")
    need("indigo-core: stage2_cp4_boot1=done exit=0")
    rematch(r"indigo-net: http_request id=\d+ method=POST path=/_matrix/client/v3/login status=200 body_bytes=\d+ tls=TLSv1\.3", "net login request")
    rematch(r"indigo-net: http_request id=\d+ method=POST path=/_matrix/client/v3/keys/upload status=200 body_bytes=\d+ tls=TLSv1\.3", "net keys upload request")
    rematch(r"indigo-net: http_request id=\d+ method=GET path=/_matrix/client/v3/sync\?timeout=0&filter=\S+ status=200 body_bytes=\d+ tls=TLSv1\.3", "net initial sync request")
    rematch(r"indigo-net: http_request id=\d+ method=GET path=/_matrix/client/v3/sync\?timeout=0&since=\S+ status=200 body_bytes=\d+ tls=TLSv1\.3", "net incremental sync request")
    rematch(r"indigo-net: http_request id=\d+ method=POST path=/_matrix/client/v3/keys/query status=200 body_bytes=\d+ tls=TLSv1\.3", "net keys query request")
else:
    rematch(r"indigo-core: boot2_stale_lock same_boot=false pid_live=(true|false) stale=true reason=different_boot reason_from_previous_boot=true pid=\d+ start_ms=\d+", "boot2 stale lock")
    rematch(r"indigo-core: boot2_guard_reclaim code=ok cleanup_used=true new_pid=\d+", "boot2 guard reclaim")
    need("indigo-core: session_restore files=2 fields_match=true token_redacted=true")
    need("indigo-core: wrong_passphrase_session rejected=true code=E_STORE_UNLOCK")
    need("indigo-core: wrong_passphrase_store rejected=true code=E_STORE_UNLOCK")
    need("indigo-core: boot2_store_open=ok")
    need("indigo-core: boot2_trust device_verified=true verification_record=true trust_survived=true")
    rematch(r"indigo-core: boot2_sync_state next_batch_present=true next_batch_len=\d+", "boot2 sync state")
    rematch(r"indigo-core: boot2_sync_incremental status=200 since_used=true next_batch_present=true to_device_events=\d+ processed_to_device=\d+", "boot2 sync incremental")
    rematch(r"indigo-core: boot2_verify store_open=ok session_restore=ok identity_match=true ed25519=true curve25519=true trust_survived=true next_batch_survived=true files_scanned=\d+ bytes_scanned=\d+ disk_plaintext_hits=0 token_zeroized=true", "boot2 verify")
    need("indigo-core: boot2_guard_release code=ok")
    need("indigo-core: stage2_cp4_boot2=done exit=0")
    rematch(r"indigo-net: http_request id=\d+ method=GET path=/_matrix/client/v3/sync\?timeout=0&since=\S+ status=200 body_bytes=\d+ tls=TLSv1\.3", "net boot2 sync request")
until("indigo-core exits 0", lambda: re.search(r"indigo-core \(pid \d+\) exited with status 0", everything()[start:]), 20)
until("indigo-net exits 0", lambda: re.search(r"indigo-net \(pid \d+\) exited with status 0", everything()[start:]), 20)
print("indigo stage2 cp4 boot %d: passed in guest" % BOOT, file=sys.stderr)
"#####;

pub(crate) fn cp4_script(boot: u32, deadline_secs: u32) -> String {
    let mut script = viewer_prelude("indigo stage2 cp4 test failed:", "INDIGO_CP4_LOG", 12000);
    script.push_str(CP4_COMMON_BODY);
    script.push_str(&with_boot_and_deadline(CP4_BOOT_BODY, boot, deadline_secs));
    script
}

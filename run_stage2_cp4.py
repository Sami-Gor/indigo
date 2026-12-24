#!/usr/bin/env python3
"""Boot the combined VioletOS AArch64 image TWICE with the same persistent
QEMU disk image and exercise Indigo Stage 2 Checkpoint 4:

Boot 1: password login through indigo-net over capability-scoped IPC against
the local throwaway test homeserver, encrypted store + session persist,
device-key upload, initial minimal GET /sync (timeout=0, minimal filter) with
next_batch persisted in the encrypted crypto store, incremental GET /sync with
since=<next_batch>, POST /keys/query + trust compute, in-guest explicit-only
SAS verification (matching emoji/decimal -> confirm -> Verified; mismatched SAS
-> abort -> Unverified), persist the trust decision, /data plaintext scan, and
leave the guard lock held.

Boot 2 (same disk image, new QEMU boot): reclaim the stale boot-1 lock,
restore the encrypted session with the correct passphrase, wrong passphrase
fails closed for session + store, prove the verified trust state AND the
next_batch survived the restart, run a live incremental /sync using the
restored next_batch, /data plaintext scan. No UI, no offline queue, no
matrix.org.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
VIOLET = Path(os.environ.get("VIOLETOS_DIR", str(ROOT.parent / "violetos-indigo-base")))
IMAGE = VIOLET / "build/sel4/qemu-aarch64"
PERSIST = ROOT / "build/cp4/image"
STATE = Path(os.environ.get("TEST_HOMESERVER_STATE", str(ROOT / "build/tmp/test-homeserver")))
sys.path.insert(0, str(VIOLET / "tools"))
sys.path.insert(0, str(VIOLET / "image/packages"))
sys.path.insert(0, str(VIOLET / "targets/qemu"))
import home_grid  # noqa: E402
import run  # noqa: E402

COMMON = r"""#!/usr/bin/env python3
import json, mmap, os, re, struct, sys, time
ram = open(sys.argv[1], "r+b")
log = mmap.mmap(ram.fileno(), 0x10000, offset=0x49220000 - 0x40000000)
LOG_OUT = os.environ.get("INDIGO_CP4_LOG", "")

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
    print("indigo stage2 cp4 test failed:", why, "\n--- log tail ---\n" + everything()[-12000:], file=sys.stderr)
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
start = len(everything())
n_before = home_shown()
open_icon("indigo-net")
until("indigo-net listens on IPC", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in everything()[start:], 30)
until("indigo-net returned Home", lambda: home_shown() > n_before, 30)
time.sleep(0.1)
open_icon("indigo-core")
"""

BOOT_SCRIPT = COMMON + r"""
BOOT = __BOOT__
deadline = time.monotonic() + 480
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
"""


def parse_file_lines(log_text, prefix):
    out = {}
    for m in re.finditer(r"indigo-core: " + re.escape(prefix) + r" rel=(\S+) size=(\d+) sha256=([0-9a-f]{64})", log_text):
        out[m.group(1)] = (int(m.group(2)), m.group(3))
    return out


def scan_log(path, needles):
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = []
    for label, needle in needles:
        if needle and needle in text:
            hits.append(label)
    return hits


def main():
    image_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else IMAGE
    if not (image_arg / "qemu64.json").exists():
        sys.exit(f"missing AArch64 image at {image_arg}")
    cpio = (image_arg / "initfs.cpio").read_bytes()
    for probe in ("indigo-core", "indigo-net"):
        if f"apps/{probe}".encode() not in cpio:
            sys.exit(f"initfs.cpio has no apps/{probe}; build the CP4 image first")
        if f"@{probe}\n".encode() not in cpio:
            sys.exit(f"initfs.cpio has no @{probe} manifest; mutual IPC grant missing")
    if b"etc/indigo/test-config.json" not in cpio:
        sys.exit("initfs.cpio has no etc/indigo/test-config.json; package the CP4 image first")
    names = home_grid.apps(cpio)
    for probe in ("indigo-core", "indigo-net"):
        if probe not in names:
            sys.exit(f"Home grid does not list {probe}: {names}")
    mapping = STATE / "mapping.json"
    config_path = STATE / "test-config.json"
    if not mapping.exists() or not config_path.exists():
        sys.exit(f"missing test homeserver state under {STATE}; run scripts/test-homeserver-start.sh and scripts/test-homeserver-test-config.py")
    os.environ["VIOLET_NET_HOSTS"] = mapping.read_text().strip()
    cfg = json.loads(config_path.read_text())

    PERSIST.mkdir(parents=True, exist_ok=True)
    for name in ("qemu64.bin", "qemu64.json", "initfs.cpio"):
        link = PERSIST / name
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to((image_arg / name).resolve())
    # Fresh disk for boot 1; the same disk file is reused for boot 2.
    for name in ("stopwatch.disk", "stopwatch.disk.rootkey", "stopwatch.disk.packages"):
        p = PERSIST / name
        if p.exists():
            p.unlink()

    logs = {}
    for boot in (1, 2):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["VIOLET_ARCH"] = "aarch64"
            log_path = ROOT / f"stage2-cp4-boot{boot}-guest.log"
            if log_path.exists():
                log_path.unlink()
            os.environ["INDIGO_CP4_LOG"] = str(log_path)
            run.IMAGES["aarch64"] = PERSIST
            viewer = Path(tmp) / "input.py"
            viewer.write_text(home_grid.viewer(BOOT_SCRIPT.replace("__BOOT__", str(boot)), cpio))
            viewer.chmod(0o755)
            disk_marker = str(PERSIST / "stopwatch.disk")
            subprocess.run(["pkill", "-f", disk_marker], capture_output=True)
            time.sleep(1.0)
            rc = None
            for attempt in range(4):
                try:
                    rc = run.main(str(viewer))
                    break
                except Exception as exc:  # transient QEMU launch/teardown race
                    print(f"transient QEMU launch error on boot {boot} (attempt {attempt + 1}): {exc}", file=sys.stderr)
                    subprocess.run(["pkill", "-f", disk_marker], capture_output=True)
                    time.sleep(3.0)
            if rc is None:
                sys.exit(f"QEMU failed to launch on boot {boot}")
        if rc != 0:
            sys.exit(f"run.main returned {rc} on boot {boot}")
        logs[boot] = log_path
        print(f"guest log saved: {log_path}")

    boot1 = logs[1].read_text(encoding="utf-8", errors="replace")
    boot2 = logs[2].read_text(encoding="utf-8", errors="replace")

    # /data write-back proof: boot 2 pre-open digests must match boot 1 final.
    d1 = parse_file_lines(boot1, "boot1_file")
    d2 = parse_file_lines(boot2, "boot2_pre_file")
    if not d1:
        sys.exit("boot1 has no /data digests")
    if set(d1) != set(d2):
        sys.exit(f"/data file set mismatch across reboot: boot1={sorted(d1)} boot2={sorted(d2)}")
    for rel in sorted(d1):
        if d1[rel] != d2[rel]:
            sys.exit(f"/data write-back mismatch for {rel}: boot1={d1[rel]} boot2={d2[rel]}")
    print(f"/data write-back verified: {len(d1)} files identical across QEMU teardown/reboot")
    for rel in sorted(d1):
        print(f"  {rel}: size={d1[rel][0]} sha256={d1[rel][1]}")

    # Full saved guest-log scans: no canary, password, passphrase, token
    # prefix, Authorization header, SAS info string, or matrix.org target.
    needles = [
        ("canary_message", cfg.get("canary_message", "")),
        ("password", cfg.get("password", "")),
        ("unlock_passphrase", cfg.get("unlock_passphrase", "")),
        ("token_prefix", "syt_"),
        ("authorization_bearer", "Authorization: Bearer"),
        ("bearer_word", "Bearer "),
        ("sas_info_string", "MATRIX_KEY_VERIFICATION"),
        ("sas_debug_label", "SasSession"),
        ("matrix_org_host", "matrix.org"),
    ]
    for boot in (1, 2):
        hits = scan_log(logs[boot], needles)
        if hits:
            sys.exit(f"guest log scan FAILED for {logs[boot]}: hits={hits}")
        print(f"full guest log scan clean: {logs[boot]} ({logs[boot].stat().st_size} bytes) hits=0")
    print("indigo stage2 cp4: passed (2 boots, login -> minimal sync -> keys/query trust -> explicit-only SAS verified/mismatch -> restart -> trust + next_batch survived)")


if __name__ == "__main__":
    main()

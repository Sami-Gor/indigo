#!/usr/bin/env python3
"""Boot the combined VioletOS AArch64 image TWICE with the same persistent
QEMU disk image and exercise Indigo Stage 2 Checkpoint 2:

Boot 1: persistent encrypted SqliteCryptoStore (`with_low_memory_config`,
passphrase, synchronous=FULL), StoreCipher session record, single-instance
guard, wrong-passphrase/tampered/missing fail-closed checks, plaintext scan of
/data, 5 real-SIGKILL crash iterations mid-write with per-iteration recovery,
and a held guard lock left behind for the reboot test. No network requests.

Boot 2 (same disk image, new QEMU boot): proves /data write-back survived QEMU
teardown (file sizes+SHA-256 match boot 1 before opening SQLite), /tmp was
cleared, the stale boot-1 lock is reclaimed via the different-boot +
O_EXCL cleanup-marker path, and the encrypted store + session restore with the
same identity and a usable Megolm ratchet.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
VIOLET = Path(os.environ.get("VIOLETOS_DIR", str(ROOT.parent / "violetos-indigo-base")))
IMAGE = VIOLET / "build/sel4/qemu-aarch64"
PERSIST = ROOT / "build/cp2/image"
sys.path.insert(0, str(VIOLET / "tools"))
sys.path.insert(0, str(VIOLET / "image/packages"))
sys.path.insert(0, str(VIOLET / "targets/qemu"))
import home_grid  # noqa: E402
import run  # noqa: E402

COMMON = r"""#!/usr/bin/env python3
import json, mmap, os, re, struct, sys, time
ram = open(sys.argv[1], "r+b")
log = mmap.mmap(ram.fileno(), 0x10000, offset=0x49220000 - 0x40000000)
LOG_OUT = os.environ.get("INDIGO_CP2_LOG", "")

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
    print("indigo stage2 cp2 test failed:", why, "\n--- log tail ---\n" + everything()[-12000:], file=sys.stderr)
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
open_icon("indigo-core")
"""

BOOT_SCRIPT = COMMON + r"""
BOOT = __BOOT__
deadline = time.monotonic() + 480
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
"""


def make_script(boot):
    return BOOT_SCRIPT.replace("__BOOT__", str(boot))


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
            sys.exit(f"initfs.cpio has no apps/{probe}; build the CP2 image first")
        if f"@{probe}\n".encode() not in cpio:
            sys.exit(f"initfs.cpio has no @{probe} manifest; mutual IPC grant missing")
    if b"etc/indigo/cp2-unlock" not in cpio:
        sys.exit("initfs.cpio has no etc/indigo/cp2-unlock; package the CP2 image first")
    names = home_grid.apps(cpio)
    for probe in ("indigo-core", "indigo-net"):
        if probe not in names:
            sys.exit(f"Home grid does not list {probe}: {names}")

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
            log_path = ROOT / f"stage2-cp2-boot{boot}-guest.log"
            if log_path.exists():
                log_path.unlink()
            os.environ["INDIGO_CP2_LOG"] = str(log_path)
            run.IMAGES["aarch64"] = PERSIST
            viewer = Path(tmp) / "input.py"
            viewer.write_text(home_grid.viewer(make_script(boot), cpio))
            viewer.chmod(0o755)
            # Make sure no orphaned QEMU from a previous boot still holds the
            # image's disk write lock (match only this suite's unique path).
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

    # /data write-back proof: boot 2 digests BEFORE opening SQLite must match
    # boot 1 final digests exactly for every file on disk.
    d1 = parse_file_lines(boot1, "boot1_file")
    d2 = parse_file_lines(boot2, "boot2_pre_file")
    for required in ("session.enc", "session-key.enc", "guard.lock/record", "crypto/matrix-sdk-crypto.sqlite3"):
        if required not in d1:
            sys.exit(f"boot1 missing digest for {required}")
        if required not in d2:
            sys.exit(f"boot2 missing pre-open digest for {required}")
    if set(d1) != set(d2):
        sys.exit(f"/data file set mismatch across reboot: boot1={sorted(d1)} boot2={sorted(d2)}")
    for rel in sorted(d1):
        if d1[rel] != d2[rel]:
            sys.exit(f"/data write-back mismatch for {rel}: boot1={d1[rel]} boot2={d2[rel]}")
    print(f"/data write-back verified: {len(d1)} files identical across QEMU teardown/reboot")
    for rel in sorted(d1):
        print(f"  {rel}: size={d1[rel][0]} sha256={d1[rel][1]}")

    # Full saved guest-log scans: no canary bodies, no passphrase, no token,
    # no Authorization header/placeholder.
    unlock = (ROOT / "build/cp2/unlock.txt")
    passphrase = unlock.read_text().strip() if unlock.exists() else ""
    needles = [
        ("cp1_canary_body", "INDIGO-CP1-CANARY-BODY-7f3a9c2e-DO-NOT-LOG"),
        ("cp2_canary_body", "INDIGO-CP2-CANARY-BODY-3c8e1d7a-DO-NOT-LOG"),
        ("unlock_passphrase", passphrase),
        ("token_prefix", "syt_cp2_"),
        ("authorization_bearer", "Authorization: Bearer"),
        ("empty_bearer_placeholder", "Bearer "),
    ]
    for boot in (1, 2):
        hits = scan_log(logs[boot], needles)
        if hits:
            sys.exit(f"guest log scan FAILED for {logs[boot]}: hits={hits}")
        print(f"full guest log scan clean: {logs[boot]} ({logs[boot].stat().st_size} bytes) hits=0")
    print("indigo stage2 cp2: passed (2 boots, persistent /data write-back, 5 SIGKILL crash iterations, stale-boot guard reclaim, encrypted store/session restore)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Boot the combined VioletOS AArch64 image and exercise Indigo Stage 2
Checkpoint 1: indigo-core (zero Cap::Net) runs an in-memory OlmMachine probe
(identity/one-time keys, sign/verify, outgoing request shape, Olm/Megolm
roundtrip with a canary body) and then holds a full-duplex protocol v2 session
with indigo-net over the capability-scoped IPC channel (concurrent reader and
writer threads, PING/PONG in both directions, a multi-chunk SYNC_BATCH,
SYNC_ACK and SYNC_STOP)."""
import os
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
VIOLET = Path(os.environ.get("VIOLETOS_DIR", str(ROOT.parent / "violetos-indigo-base")))
IMAGE = VIOLET / "build/sel4/qemu-aarch64"
sys.path.insert(0, str(VIOLET / "tools"))
sys.path.insert(0, str(VIOLET / "image/packages"))
sys.path.insert(0, str(VIOLET / "targets/qemu"))
import home_grid  # noqa: E402
import run  # noqa: E402
sys.path.insert(0, str(ROOT / "tools" / "e2e"))
import guest  # noqa: E402

SCRIPT = guest.viewer_prelude("indigo stage2 cp1 test failed:", "INDIGO_CP1_LOG") + r"""

n = home_shown()
start = len(everything())
open_icon("indigo-net")
until("indigo-net listens on IPC", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in everything()[start:], 30)
until("indigo-net returned Home", lambda: home_shown() > n, 30)
time.sleep(.1)
open_icon("indigo-core")

deadline = time.monotonic() + 180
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
"""


def main():
    image_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else IMAGE
    cpio = guest.require_image(image_arg, apps=("indigo-core", "indigo-net"), require_ipc=True, violet_dir=VIOLET)
    log_path = ROOT / "stage2-cp1-guest.log"
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / "image"
        guest.stage_image(image_arg, image, fresh_disk=False)
        rc = guest.run_viewer(image, cpio, SCRIPT, env={"VIOLET_ARCH": "aarch64", "INDIGO_CP1_LOG": str(log_path)}, retries=1)
    if rc != 0:
        sys.exit(f"run.main returned {rc}")
    print(f"guest log verified: {log_path}")


if __name__ == "__main__":
    main()

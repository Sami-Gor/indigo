#!/usr/bin/env python3
"""Boot the combined VioletOS AArch64 image and exercise Indigo Stage 1:
indigo-net (Cap::Net) listens on capability-scoped IPC, enforces the egress
guard, proxies /_matrix/client/versions with TLS 1.3; indigo-core (zero
Cap::Net) connects over IPC and verifies the bounded response."""
import json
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

SCRIPT = r"""#!/usr/bin/env python3
import json, mmap, os, re, struct, sys, time
ram = open(sys.argv[1], "r+b")
log = mmap.mmap(ram.fileno(), 0x10000, offset=0x49220000 - 0x40000000)
LOG_OUT = os.environ.get("INDIGO_STAGE1_LOG", "")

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
    print("indigo stage1 test failed:", why, "\n--- log tail ---\n" + everything()[-8000:], file=sys.stderr)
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

# Start indigo-net first (Cap::Net). It listens, then asks the runtime to go
# Home so the script can launch indigo-core from Home.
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
"""


def main():
    image_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else IMAGE
    if not (image_arg / "qemu64.json").exists():
        sys.exit(f"missing AArch64 image at {image_arg}")
    cpio = (image_arg / "initfs.cpio").read_bytes()
    for probe in ("indigo-core", "indigo-net"):
        if f"apps/{probe}".encode() not in cpio:
            sys.exit(f"initfs.cpio has no apps/{probe}; build the Stage 1 image first")
        if f"@{probe}\n".encode() not in cpio:
            sys.exit(f"initfs.cpio has no @{probe} manifest; mutual IPC grant missing")
    names = home_grid.apps(cpio)
    for probe in ("indigo-core", "indigo-net"):
        if probe not in names:
            sys.exit(f"Home grid does not list {probe}: {names}")
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / "image"
        image.mkdir()
        for name in ("qemu64.bin", "qemu64.json", "initfs.cpio"):
            (image / name).symlink_to((image_arg / name).resolve())
        os.environ["VIOLET_ARCH"] = "aarch64"
        os.environ["INDIGO_STAGE1_LOG"] = str(ROOT / "stage1-guest.log")
        run.IMAGES["aarch64"] = image
        viewer = Path(tmp) / "input.py"
        viewer.write_text(home_grid.viewer(SCRIPT, cpio))
        viewer.chmod(0o755)
        rc = run.main(str(viewer))
    if rc != 0:
        sys.exit(f"run.main returned {rc}")
    print(f"guest log verified: {ROOT / 'stage1-guest.log'}")


if __name__ == "__main__":
    main()

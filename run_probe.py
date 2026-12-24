#!/usr/bin/env python3
"""Boot the AArch64 VioletOS image and launch /apps/indigo-probe from Home.

The image must have been built with the indigo-probe app injected (see
package-probe-aarch64.sh). This script uses the same QEMU machine, relay and
home_grid viewer helper as targets/qemu/test_system.py, but drives only the
Stage 0 probe and records the Open Runtime log.
"""
import json
import os
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
VIOLET = ROOT / "violetos"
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
deadline = time.monotonic() + 180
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
"""


def main():
    image_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else IMAGE
    if not (image_arg / "qemu64.json").exists():
        sys.exit(f"missing AArch64 image at {image_arg}")
    cpio = (image_arg / "initfs.cpio").read_bytes()
    if b"apps/indigo-probe" not in cpio:
        sys.exit("initfs.cpio has no apps/indigo-probe; build the probe image first")
    if b"@indigo-probe\n" not in cpio:
        sys.exit("initfs.cpio has no @indigo-probe manifest; the app would be denied net")
    names = home_grid.apps(cpio)
    if "indigo-probe" not in names:
        sys.exit(f"Home grid does not list indigo-probe: {names}")
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / "image"
        image.mkdir()
        for name in ("qemu64.bin", "qemu64.json", "initfs.cpio"):
            (image / name).symlink_to((image_arg / name).resolve())
        os.environ["VIOLET_ARCH"] = "aarch64"
        os.environ["INDIGO_PROBE_LOG"] = str(ROOT / "probe-guest.log")
        run.IMAGES["aarch64"] = image
        viewer = Path(tmp) / "input.py"
        viewer.write_text(home_grid.viewer(SCRIPT, cpio))
        viewer.chmod(0o755)
        rc = run.main(str(viewer))
    if rc != 0:
        sys.exit(f"run.main returned {rc}")
    print(f"guest log verified: {ROOT / 'probe-guest.log'}")


if __name__ == "__main__":
    main()

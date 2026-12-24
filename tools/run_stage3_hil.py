#!/usr/bin/env python3
"""Hardware-in-the-loop (HIL) runner stub for the Stage 3 handset checks.

The emulator journey (`tools/run_stage3_e2e.py`) cannot close Gate 3D (real
Wi-Fi/WPA3, radio, battery/thermal, USB Diagnostics) or full Gate 3C (handset
touch/display/frame-budget). This stub:

  - detects an attached Moto G Pure XT2163DL (ellis) via `moto-debug` or a
    Moto G Play 2024 XT2413-2 (fogona) via `fogona-host`;
  - when no device is attached prints `stage3-hil: SKIPPED — ...` and exits 0
    (never fails CI, never fakes a PASS);
  - when a device is attached never auto-marks checks PASS: it prints the
    bench checklist (tools/e2e/hil.md) and exits 0 with status READY_FOR_BENCH.

The host-side phases P2..P7 of the emulator journey are reused where the
device transport allows; the handset-only checks are listed below so the
matrix is explicit and no gate is closed on emulator evidence.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

HOST_PHASES = [
    "P2 session create (TLS 1.3 login, session.enc + session-epoch, epoch E0, Cap::Net denial)",
    "P3 message round-trip over TLS 1.3 (trusted CA, egress guard, untrusted CA rejected)",
    "P4 lock/unlock draft preserved",
    "P5 reboot + resume at epoch E0, older session.enc rejected as session_rollback",
    "P6 stanza persistence across reboot, deterministic frame hash",
    "P7 clean shutdown (fsync, plaintext scan, guard release, exit 0)",
]

HANDSET_ONLY = [
    ("3D-01", "Wi-Fi: join WPA2 and WPA3 (SAE), drop and reconnect; confirm data path"),
    ("3D-02", "Captive portal detected and sign-in flow completes"),
    ("3D-03", "Radio / cellular data bridge (Phone Internet / relay) end to end"),
    ("3D-04", "Battery, charging, thermal levels and power button/lock behaviour"),
    ("3D-05", "USB Diagnostics snapshot: fogona-host status/log or moto-debug"),
    ("3D-06", "Cold power-cycle persistence of /data, trust state and credentials"),
    ("3C-01-full", "Handset display: no Indigo pixels in the top Violet System band"),
    ("3C-02-full", "Handset touch: physical touch targets and rapid double-tap SEND"),
    ("3C-03-full", "Handset keyboard occlusion and lock/resume draft preservation"),
    ("3C-04-full", "Handset display wrapping: 10k chars + Arabic/CJK/emoji/ZWJ"),
    ("3C-05-full", "Handset extreme strings (empty/10k/RTL/emoji) + frame-budget sign-off"),
]


def find_tool(name, extra_candidates):
    for cand in extra_candidates:
        p = ROOT / cand
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return shutil.which(name)


def run_quiet(cmd, timeout=10):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return out.returncode, (out.stdout or "") + (out.stderr or "")
    except Exception as exc:
        return -1, str(exc)


def detect_device():
    """Return (model, serial, tool, detail) or (None, None, None, reason)."""
    fogona = find_tool("fogona-host", ["build/sel4/fogona/fogona-host"])
    if fogona:
        rc, out = run_quiet([fogona, "status"], timeout=10)
        low = out.lower()
        if rc == 0 and out.strip() and not any(x in low for x in ("no device", "not found", "no phone", "disconnected")):
            serial = ""
            m = re.search(r"(?:serial|serialno)[=: ]+([A-Za-z0-9._:-]+)", out, re.I)
            if m:
                serial = m.group(1)
            return "XT2413-2 (Moto G Play 2024, fogona)", serial, fogona, out.strip().splitlines()[0][:160]
    moto = find_tool("moto-debug", ["build/moto-debug"])
    if moto:
        rc, out = run_quiet([moto], timeout=10)
        low = out.lower()
        if rc == 0 and out.strip() and not any(x in low for x in ("no device", "not found", "no phone", "disconnected", "waiting for")):
            serial = ""
            m = re.search(r"(?:serial|serialno)[=: ]+([A-Za-z0-9._:-]+)", out, re.I)
            if m:
                serial = m.group(1)
            return "XT2163DL (Moto G Pure, ellis)", serial, moto, out.strip().splitlines()[0][:160]
    return None, None, None, (
        "no XT2163DL / XT2413-2 handset attached (fogona-host / moto-debug not found "
        "or reported no device); handset-only checks remain PENDING"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", default="", help="optional path for a machine-readable status file")
    args = parser.parse_args()

    model, serial, tool, detail = detect_device()
    checks = [
        {"id": cid, "check": text, "status": "PENDING", "evidence": "handset-only; see tools/e2e/hil.md"}
        for cid, text in HANDSET_ONLY
    ]
    if model is None:
        status = "SKIPPED"
        print(f"stage3-hil: SKIPPED — {detail}")
        print("stage3-hil: emulator evidence does not close Gates 3C/3D; run the bench procedure in tools/e2e/hil.md")
        result = {
            "stage": "stage3-hil",
            "status": status,
            "reason": detail,
            "device": None,
            "host_phases": HOST_PHASES,
            "handset_checks": checks,
            "passes_claimed": 0,
        }
        if args.json:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return 0

    status = "READY_FOR_BENCH"
    print(f"stage3-hil: device detected — {model}" + (f" serial={serial}" if serial else ""))
    print(f"stage3-hil: detector={tool}: {detail}")
    print("stage3-hil: this stub does not auto-mark checks PASS; run the bench steps in tools/e2e/hil.md")
    print("stage3-hil: host-side phases to reuse: " + "; ".join(HOST_PHASES))
    print("stage3-hil: handset-only checks pending: " + ", ".join(cid for cid, _ in HANDSET_ONLY))
    result = {
        "stage": "stage3-hil",
        "status": status,
        "device": {"model": model, "serial": serial, "detector": tool},
        "host_phases": HOST_PHASES,
        "handset_checks": checks,
        "passes_claimed": 0,
    }
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# Stage 3 Hardware-in-the-Loop (HIL) bench

This document covers the **handset-only** Stage 3 checks that the QEMU
emulator cannot close:

- **Gate 3D** — 3D-01..06: real WPA2/WPA3, captive portal, cellular/radio
  bridge, battery/charging/thermal/power button, USB Diagnostics snapshot,
  cold power-cycle persistence.
- **Full Gate 3C** — handset touch, real display, physical band, frame-budget
  and extreme-string sign-off (3C-01..05); the emulator only proves the
  layout/input level (see `output/stage3-emulator-results.md`).

The emulator journey (`tools/run_stage3_e2e.py`) is **not** a substitute for
these checks. Emulator runs must never mark 3C or 3D closed.

## Runner

`tools/run_stage3_hil.py` is a safe stub:

- detects an attached **Moto G Pure XT2163DL (`ellis`)** via `moto-debug`
  (`build/moto-debug` or on `PATH`) or a **Moto G Play 2024 XT2413-2
  (`fogona`)** via `fogona-host` (`build/sel4/fogona/fogona-host` or on
  `PATH`);
- when no handset is attached it prints `stage3-hil: SKIPPED — ...` and exits
  **0** (never fails CI, never fakes a PASS);
- when a handset is present it never marks checks PASS automatically: it
  prints the bench checklist and exits 0 with status `READY_FOR_BENCH`.

```sh
python3 tools/run_stage3_hil.py            # SKIP cleanly on CI / no phone
python3 tools/run_stage3_hil.py --json build/stage3-hil.json
```

## Bench record

Fill this in for every handset run:

| Field | Value |
| --- | --- |
| Device model | Moto G Pure XT2163DL (`ellis`) / Moto G Play 2024 XT2413-2 (`fogona`) |
| Serial | `fastboot devices` / `fastboot getvar serialno` |
| VioletOS pin | `262b9f2ac2a462dc34b758f72cc566b5e422dd0c` (see `violetos-pin.txt`) |
| Indigo commit SHA | `git rev-parse HEAD` of the Indigo checkout under test |
| Image flashed | path + SHA-256 of the VioletOS handset boot image |
| USB access | Settings › USB access enabled for the run (and the phone unlocked) |
| Host tools | VioletOS checkout at the same pin (`fogona-host`, `moto-debug`, `moto-package`) |

## Flashing (VioletOS handset image)

All flashing and handset tooling lives in the VioletOS repository at the pin
in `violetos-pin.txt`; do not flash from an unpinned tree.

- **Fogona (XT2413-2 / Moto G Play 2024):** build the fogona image in VioletOS
  (`make moto` / `targets/moto-g-play-2024/build.py` as documented in the
  VioletOS README) and use `tools/violet_dev.py handset --serial SERIAL` or
  `tools/violet_moto.py` to flash/verify the slot. Build the host helper with
  `cc -O2 targets/moto-g-play-2024/fogona_host.c $(pkg-config --cflags --libs libusb-1.0) -o build/sel4/fogona/fogona-host`.
- **Ellis (XT2163DL / Moto G Pure):** build the AArch64 Moto image
  (`build/sel4/moto-aarch64/boot.img`) in VioletOS and flash with
  `services/usb-diagnostics/host/moto-flash build/sel4/moto-aarch64/boot.img`
  (see the VioletOS README: `moto-flash` keeps the storage volume unless
  `--wipe-storage` is passed; slot-A-only devices follow the VioletOS
  "flashing and recovering a slot-A-only handset" steps).
- After boot, turn on **Settings › USB access** (Allow on the phone, plus the
  passcode if set). Without it `fogona-host`/`moto-debug` can only read the
  short health status and restart the phone.

## Host-side phases reused from the emulator journey

Where the handset transport permits, the same host-side checks from
`tools/run_stage3_e2e.py` P2..P7 are reused against the real device:

- **P2 session create:** login over TLS 1.3 to the throwaway homeserver,
  `session.enc` + `session-epoch` written, epoch E0 recorded, Cap::Net denial
  probes.
- **P3 message round-trip:** keypad message -> encrypted PUT over real TLS 1.3;
  trusted CA accepted; planted loopback/link-local target blocked; untrusted
  CA rejected without a crash.
- **P4 lock/unlock:** screen-off/lock and unlock preserve the draft.
- **P5 reboot + resume:** real power-cycle restores at epoch E0 with no
  regression; older `session.enc` rejected as `session_rollback`.
- **P6 stanza persistence:** several stanzas survive the reboot in order;
  identical state yields an identical frame hash.
- **P7 clean shutdown:** graceful stop, state files fsynced, no Supervisor
  restart loop or panic.

The emulator driver (`tools/e2e/guest.py`) and `tools/run_stage3_hil.py` share
the phase names and JSON shape; the device transport is intentionally left to
the bench run so nothing is auto-marked PASS.

## Handset-only checks (3D-01..06 and full 3C-01..05)

| ID | Bench procedure | Evidence to attach |
| --- | --- | --- |
| 3D-01 | Join WPA2 and WPA3 (SAE) access points, drop the AP, reconnect; confirm data path | Wi-Fi logs + `fogona-host wifi-health` / `moto-wifi-profile --saved` |
| 3D-02 | Captive portal detected, sign-in flow completes | Screen capture + log |
| 3D-03 | Radio / cellular data bridge (Phone Internet / relay) end to end | `fogona-host`/`moto-debug` status + relay log |
| 3D-04 | Battery %, charging, thermal levels, power button/lock behaviour | status snapshot + thermal readings |
| 3D-05 | USB Diagnostics: `fogona-host status` / `log` (fogona) or `moto-debug` (ellis) snapshot captured | pasted/linked snapshot |
| 3D-06 | Cold reboot (real power cycle): `/data`, trust state and credentials survive | before/after digest or log evidence |
| 3C-01 | Physical display: no Indigo pixels in the top Violet System band | photo/screenshot of the band boundary |
| 3C-02 | Real touch targets / SEND double-tap accuracy | touch log + frame hash |
| 3C-03 | Real keyboard + lock/resume draft preservation | screenshots + log |
| 3C-04 | Wrapping on the handset display (10k + Arabic/CJK/emoji/ZWJ) | screenshots |
| 3C-05 | Extreme strings (empty, 10k, RTL/emoji) and frame-budget/fps sign-off | screenshots + frame timing |

Do not paste passphrases, tokens, room contents or personal data into logs or
issues. Use the `.github/ISSUE_TEMPLATE/handset-stage3.md` template to record
results.

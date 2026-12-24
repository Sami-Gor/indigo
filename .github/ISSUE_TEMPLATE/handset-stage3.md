---
name: Handset verification report (Gate 3D / full 3C)
about: Report physical handset results for Gate 3D (Wi-Fi/WPA3, captive portals, radio, battery, USB Diagnostics) and full Gate 3C touch/display/frame-budget sign-off
title: "Gate 3D: handset verification wanted (XT2163DL / XT2413-2)"
labels: ["help wanted", "hardware", "stage-3"]
assignees: ''
---

## Device and build

- **Device model** (tick one):
  - [ ] Moto G Pure — XT2163DL (`ellis`)
  - [ ] Moto G Play 2024 — XT2413-2 (`fogona`)
- **Serial:** <!-- fastboot getvar serialno (or fastboot devices) -->
- **VioletOS pin:** `262b9f2ac2a462dc34b758f72cc566b5e422dd0c`
- **Indigo commit SHA:** <!-- e.g. the main commit under test -->
- **Image flashed** (path + SHA-256):
- **USB access:** Settings › USB access enabled for this run? yes/no

## USB Diagnostics setup and evidence

Turn on **Settings › USB access** on the phone (Allow on the phone's question,
plus the passcode if set). Without it the host can only find the phone and read
a short health status.

**Moto G Play 2024 (XT2413-2, fogona):**

```sh
cc -O2 targets/moto-g-play-2024/fogona_host.c $(pkg-config --cflags --libs libusb-1.0) -o build/sel4/fogona/fogona-host
build/sel4/fogona/fogona-host status
build/sel4/fogona/fogona-host log
build/sel4/fogona/fogona-host wifi-health   # Wi-Fi trials and counters
```

**Moto G Pure (XT2163DL, ellis):**

```sh
make moto-debug            # or run build/moto-debug for a status snapshot
build/moto-debug
services/usb-diagnostics/host/moto-wifi-profile --saved   # saved Wi-Fi profiles
```

- `fogona-host status` / `moto-debug` output (paste or link):

```text

```

- `fogona-host log` or runtime log (paste or link):

```text

```

## Gate 3D — handset tests (PASS/FAIL per test)

| ID | Test | Result (PASS/FAIL) | Log / screenshot evidence |
| --- | --- | --- | --- |
| 3D-01 | Wi-Fi: join WPA2 and WPA3 (SAE) networks, drop and reconnect; confirm data path | | |
| 3D-02 | Captive portal: detected, sign-in flow completes | | |
| 3D-03 | Radio / cellular data bridge (Phone Internet / relay) end to end | | |
| 3D-04 | Battery, charging, thermal levels and power button/lock behaviour | | |
| 3D-05 | USB Diagnostics: `fogona-host status`/`log` (fogona) or `moto-debug` (ellis) snapshot captured | | |
| 3D-06 | Cold reboot persistence: `/data`, trust state and credentials survive a real power cycle | | |

## Full Gate 3C — handset touch / display / frame-budget sign-off

If this build has no Indigo UI implementation yet, mark the 3C items **N/A**
and note the build SHA; do not mark them PASS until an Indigo UI is present.

| ID | Test | Result (PASS/FAIL/N/A) | Log / screenshot evidence |
| --- | --- | --- | --- |
| 3C-01 | No Indigo pixels in the top 32-row Violet System band | | |
| 3C-02 | Touch targets reachable and correctly hit | | |
| 3C-03 | Keyboard does not occlude the focused input | | |
| 3C-04 | Text wraps inside its layout box | | |
| 3C-05 | Extreme strings (empty, 10k chars, RTL/emoji) do not crash layout | | |

## Logs and screenshots

- Additional logs (attach or link):
- Screenshots (Home, Indigo UI, band boundary, keyboard): attach or link below.
- Notes / deviations:

<!-- Do not paste passphrases, tokens, room contents or personal data. -->

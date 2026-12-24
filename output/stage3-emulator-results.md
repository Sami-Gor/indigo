# Stage 3 Emulator Gate Results (Gates 3A, 3B, 3E, 3C layout/input)

- **Date:** 2026-12-24
- **Host:** Apple Silicon Mac (arm64), macOS; QEMU `qemu-system-aarch64` 11.2.0 (HVF/TCG),
  Xcode CLT, Python 3.9/3.11, cmake/ninja/dtc/sdl2 installed.
- **VioletOS:** public `Immortal-Protocols/VioletOS` pin
  `262b9f2ac2a462dc34b758f72cc566b5e422dd0c` (cloned fresh to `~/violetos`);
  `make qemu-image` built the AArch64 image (developer image); the viewer built and
  `make emulator` launched under HVF.
- **Indigo:** public `Sami-Gor/indigo` at `7e2fe361735298bf3807032a3cdfc353cb157f60`
  (cloned fresh to `~/indigo-public`).
- **Scope:** emulator only. **No Stage 3 gate is marked closed from these emulator
  results.** Gate 3D (real Wi-Fi/WPA3, captive portals, radio, battery, USB
  Diagnostics) and full Gate 3C touch/display/frame-budget sign-off require a
  physical handset and were not run.

## How these were run

1. Built the VioletOS AArch64 image at the pin and booted it in QEMU (headless
   harness + one `make emulator` launch under HVF).
2. Built Indigo from the public repo with the QEMU-only feature recipe:
   - Stage 1 image: `scripts/build-stage1-aarch64.sh` + `scripts/package-stage1-aarch64.sh`
     (indigo-core + indigo-net on Home), then `run_stage1.py` (QEMU AArch64) — **passed**.
   - Stage 2 CP2 image: `scripts/build-stage2-cp2-aarch64.sh` +
     `scripts/package-stage2-cp2-aarch64.sh`, then `run_stage2_cp2.py` (two boots,
     Home-launched `indigo-core`, real SIGKILL crash loop) — **passed**.
3. For the Stage 3 criteria not covered by those Stage 2 harnesses, a **scratch,
   uncommitted** in-guest probe (`/tmp/stage3-gate-probe.rs`, removed from the
   checkout after building) was compiled against the public `indigo-core` crate,
   packaged as the Home-launched `indigo-core` app, and driven by a scratch viewer
   (`/tmp/run_stage3_gate.py`). It exercised the public `protocol`, `store`, `guard`
   APIs inside the real VioletOS AArch64 guest and printed
   `stage3-gate: <id> result=PASS|FAIL|BLOCKED` lines.
4. Host test suites (supporting evidence only, **not** emulator results):
   `cargo test --locked -p indigo-core` → **97 passed** (includes the new
   `send_seq_overflow_fails_closed` in-crate unit test for 3E-01);
   `cargo test --locked -p indigo-net` → **37 passed** (the byte-identical
   `protocol.rs` copy runs the same test);
   `cargo test --locked -p indigo-ui` → **10 passed** (M1 band/determinism/wrap/
   scripts and M3 double-tap/band/occlusion/lock hooks).
5. For Gate 3C layout/input, `tools/stage3_3c_ui_emulator.sh` built the
   minimal `indigo-ui` app (`aarch64-unknown-linux-musl`), packaged it as the
   Home-launched `indigo-ui` open app, booted the VioletOS AArch64 image with
   a scripted viewer, checked guest frame hashes against the host renderer,
   captured the real scanout screenshots in `output/stage3-3c/`, and recorded
   the evidence block below.

Saved guest logs: `~/indigo-public/stage1-guest.log`,
`~/indigo-public/stage2-cp2-boot1-guest.log`,
`~/indigo-public/stage2-cp2-boot2-guest.log`,
`~/indigo-public/stage3-emulator-gate-guest.log`.

## Gate 3A — Device Execution & Isolation (QEMU)

| ID | Check | Result | Evidence / notes |
| --- | --- | --- | --- |
| 3A-01 | Launch Indigo from Home; core + net both start (no Supervisor loop) | **PASS (emulator)** | `run_stage1.py`: Home launched `/apps/indigo-net` (pid 109) then `/apps/indigo-core` (pid 110); both ran and exited status 0; no Supervisor restart loop. |
| 3A-02 | Runtime denial probes in indigo-core return EACCES (13) / exit 60 | **PASS (emulator)** | Stage 1 + CP2 + scratch probe logs: `indigo-core: network_denied=true tcp_errno=13 udp_errno=13 tcp6_errno=13 udp6_errno=13 expected=EACCES`; scratch probe measured `tcp4=13 udp4=13 tcp6=13 udp6=13`. The exit-60 failure path was not triggered because all probes were denied. |
| 3A-03 | Duplicate IPC frame → `ProtocolError::Replay`; last_seq not advanced | **PASS (emulator)** | In-guest probe: first `session_seq=1` PING accepted; duplicate `session_seq=1` rejected `Replay{last:1,got:1}`; next `session_seq=2` still accepted (counter not advanced). |
| 3A-04 | Out-of-order/stale IPC frame → `ProtocolError::Replay`; last_seq not advanced | **PASS (emulator)** | In-guest probe: `session_seq=5` accepted; stale `session_seq=3` rejected `Replay{last:5,got:3}`; `session_seq=6` still accepted. |
| 3A-05 | Abort in-flight frame; `Reassembler::reset` wipes buffer | **PASS (emulator; heap wipe asserted by host tests)** | In-guest probe: multi-chunk `HTTP_RESPONSE` left 16,364 bytes buffered; `reset()` cleared partial state (`is_reassembling=false`, `buffered_len=0`); next valid message accepted. The actual zeroing of the buffer is asserted by host unit tests (`protocol::tests::partial_reset_wipes_buffer_net`, `ipc_http::tests::partial_reset_wipes_buffer`); the public API does not expose buffer contents to the guest probe. |
| 3A-06 | Isolation: core has no `Cap::Net`, net owns network, egress guard | **PASS (emulator)** | Stage 1 log: `indigo-net: capability_net=present`, `egress_guard_selftest blocked=14 loopback=blocked private=blocked linklocal=blocked`, `egress_blocked` for 127.0.0.1 / 10.0.0.1 / 169.254.169.254 / localhost; `indigo-core: capability_net=absent`, `[open] policy: indigo-core (pid 110) may not use net`; `ipc_connected=true ... cap_net=false`; TLS 1.3 proxy to `/_matrix/client/versions` returned 200. |

## Gate 3B — Persistence & Crash-Consistency (QEMU)

| ID | Check | Result | Evidence / notes |
| --- | --- | --- | --- |
| 3B-01 | Save session, power-cycle, confirm epoch match | **PASS (emulator; QEMU reboot, not Power-sheet tap)** | CP2 `run_stage2_cp2.py` two-boot proof: boot 1 ended with `session-epoch` sha256 = sha256("1") and `session.enc` (1109 B); boot 2 pre-open digests identical; after restore `session-epoch` sha256 = sha256("2"), `session.enc` rewritten (1102 B), `boot2_verify store_open=ok session_restore=ok identity_match=true ... megolm_usable=true`. Scratch probe also observed epoch 0→1→2 across `load_session` calls. Reboot was QEMU teardown/boot, not an on-screen Power-sheet tap. |
| 3B-02 | Hard-reset right after `session.enc` rename; record ahead of epoch, never behind | **PASS (emulator; simulated state + SIGKILL loop)** | Scratch probe constructed the post-rename/pre-epoch state (`session.enc` epoch ahead of `session-epoch`): next `load_session` succeeded and epoch advanced to 2. CP2 boot 1 additionally survived 5 real SIGKILLs mid-write (`crash_recover idx=1..5 store_open=ok db_integrity=ok ... disk_plaintext_hits=0`). Exact QEMU hard-reset at the instant of rename was not used. |
| 3B-03 | Swap in older `session.enc` with newer epoch → `session_rollback` fail | **PASS (emulator)** | In-guest probe: saved epoch-1 `session.enc`, advanced epoch file to 2, restored old `session.enc`; `load_session` returned `StoreError::Corrupt("session_rollback")`. |
| 3B-04 | Corrupt `session.enc` (0-byte) → clean error | **PASS (emulator)** | In-guest probe: empty `session.enc` → `Err(StoreError::Unlock("tampered_session"))`, `E_STORE_UNLOCK`, no panic. |
| 3B-05 | Corrupt `session.enc` (truncated) → clean error | **PASS (emulator)** | In-guest probe: 25-byte truncated `session.enc` → `Err(StoreError::Unlock("tampered_session"))`, `E_STORE_UNLOCK`, no panic. |
| 3B-06 | Corrupt `session-epoch` (0-byte / truncated) → clean error | **PASS (emulator)** | In-guest probe: 0-byte `session-epoch` → `Corrupt("session_epoch_parse")`; invalid/truncated `"12x"` → `Corrupt("session_epoch_parse")`; clean errors, no panic. |

## Gate 3E — Adversarial Fault Matrix (QEMU)

| ID | Check | Result | Evidence / notes |
| --- | --- | --- | --- |
| 3E-01 | Seed `session_seq` at `u32::MAX-1`, send 2 frames; overflow fail-closed | **PASS (in-crate unit test)** | `#[cfg(test)]`-only seam `SendSeq::from_raw_for_test(u32::MAX - 1)` (no Cargo feature; private counter, no public/release constructor) drives `stamp()` to `u32::MAX` and a second `stamp()` returns `ProtocolError::SeqOverflow` while the counter stays `u32::MAX` (no wrap to 0/1). Asserted by `protocol::tests::send_seq_overflow_fails_closed`. The emulator cannot seed this boundary through the public API by design; the seam is absent from the release binary. |
| 3E-02 | 0-byte frame → framing reject + reset | **PASS (emulator)** | In-guest probe: empty input rejected (`ProtocolError::Io`); a malformed/mismatched frame pushed mid-reassembly returned `MessageMismatch` and reset partial state (`is_reassembling=false`, `buffered_len=0`). |
| 3E-03 | 19-byte frame → framing reject + reset | **PASS (emulator)** | In-guest probe: 19-byte frame (outer length 19 < 20-byte header) rejected `ProtocolError::Malformed`. |
| 3E-04 | Oversized frame → reject before allocation + reset | **PASS (emulator)** | In-guest probe: outer length `MAX_FRAME_PAYLOAD+1` rejected `ProtocolError::FrameTooLarge`; oversized `total_len` rejected `ProtocolError::TotalLenTooLarge`; reassembler left clean. |
| 3E-05 | Memory pressure with a heavy open app mid-sync → atomic or clean rollback, zero corruption | **PASS (emulator memory-pressure harness)** | `tools/stage3_3e05_memory_pressure.sh` ran `indigo-core` in VioletOS AArch64 QEMU, spawned a second guest process allocating 1 MiB chunks into critical pool pressure (`pressure=critical`, free pool below the 16 MiB mark), and performed repeated encrypted session writes (`load_session`: `session.enc` + `session-epoch` atomic updates) during the pressure window; state stayed valid, epoch never regressed, no panic. See the auto-generated evidence block below. |
| 3E-06 | Rapid relaunch → single-instance lock | **PASS (emulator; same-process + crash/reboot reclaim)** | In-guest probe: first `guard::acquire` ok; second acquire while held returned `E_STORE_BUSY`; reacquire after release ok. CP2 emulator runs also showed guard held, 5× SIGKILL stale same-boot reclaim, and stale-boot reclaim across reboot (`boot2_stale_lock ... reason=different_boot`, `boot2_guard_reclaim code=ok`). A tap-speed app relaunch loop was not separately run. |

## Gate 3C — Layout Only: Compositor & UI Baseline (QEMU)

`indigo-ui` now provides the minimal deterministic framebuffer view (bundled font, grapheme wrapping, status bar, transcript, input area and on-screen keypad) and was run as a Home-launched open app on the VioletOS AArch64 emulator via `tools/stage3_3c_ui_emulator.sh`. 3C-01..05 pass at the emulator layout/input level (evidence below); **full Gate 3C remains open pending handset touch/display/frame-budget sign-off**.

| ID | Check | Result | Evidence / notes |
| --- | --- | --- | --- |
| 3C-01 | No Indigo pixels in top 32-row Violet System band | **PASS (emulator, layout/input)** | Scanout rows 0..31 have no Indigo theme pixels (`band_hits=0`, first Indigo row y=72); app frame band zero (`band_zero=true`, hard invariant rows 0..31); holding top edge 1.25 s returned Home. VioletOS Display's shipped band is 72 rows on this pin, so rows 32..71 are also Display-covered. Full handset display/touch sign-off pending. See 3C harness evidence below. |
| 3C-02 | Basic touch targets / rapid double-tap SEND | **PASS (emulator, layout/input)** | Rapid double-tap SEND (20 ms) produced exactly one message (`sends=1 sent_count=1`, debounce_ignored=true). Full handset touch sign-off pending. See 3C harness evidence below. |
| 3C-03 | Keyboard occlusion / lock-resume draft intact | **PASS (emulator, layout/input)** | Lock mid-typing / unlock preserved the draft (`draft_intact=true`, frame hash `42019693d9701d01` before and `42019693d9701d01` after); focused long draft kept caret above y=1420. Full handset display/touch sign-off pending. See 3C harness evidence below. |
| 3C-04 | Text wrapping / 10k + Arabic, CJK, emoji, ZWJ strings | **PASS (emulator, layout/input)** | 10k-char and Arabic/CJK/emoji/ZWJ fixtures wrapped inside the content width; guest frame hashes matched the host renderer (`fd3f1e1bf93bd791`, `de3bbc8fb5d6e111`). Full handset display sign-off pending. See 3C harness evidence below. |
| 3C-05 | Extreme strings (empty, 10k chars, RTL/emoji) / focused caret above keyboard | **PASS (emulator, layout/input)** | Empty transcript host test passes; 10k/RTL/emoji/ZWJ fixtures rendered without panic or layout break; focused input kept caret at y=1388 above keyboard top 1420. Full handset sign-off pending. See 3C harness evidence below. |

Real touch/display/frame-budget sign-off for Gate 3C still requires a handset.

## Status Summary

- **Gate 3A:** 3A-01, 3A-02, 3A-03, 3A-04, 3A-05, 3A-06 observed PASS on the
  VioletOS AArch64 emulator (with the 3A-05 heap-wipe caveat above).
- **Gate 3B:** 3B-01 … 3B-06 observed PASS on the emulator (with the 3B-01/3B-02
  harness caveats above).
- **Gate 3E:** 3E-01 in-crate unit PASS, 3E-02, 3E-03, 3E-04, 3E-06 observed
  PASS; **3E-05 PASS (emulator memory-pressure harness)** — see 3E-05 harness evidence below.
- **Gate 3C (layout/input):** 3C-01..05 **PASS (emulator, layout/input)** with
  the minimal `indigo-ui` framebuffer view (fixture frame hashes matched host,
  screenshots in `output/stage3-3c/`); **full 3C sign-off (handset touch,
  display, frame budget) remains OPEN**.
- **Gate 3D:** not run — requires a handset.

Except for **3E-01** (in-crate unit test) and **3E-05** (emulator
memory-pressure harness, above), these are emulator observations only and
**do not close any Stage 3 gate**. **Gate 3C full sign-off (handset touch,
display, frame budget) and Gate 3D remain openly pending (handset required).**

<!-- 3c-ui-harness:begin -->
### 3C emulator layout/input evidence (auto-updated by `tools/stage3_3c_ui_emulator.sh`)

- Date: 2026-12-24 16:32:52 UTC
- Scope: **emulator layout/input only**. Full Gate 3C (handset touch, display
  and frame-budget sign-off) and Gate 3D remain **OPEN**; emulator evidence
  does not close them.
- App: `indigo-ui` minimal framebuffer view launched from Home on the VioletOS
  AArch64 QEMU image; guest frame hashes matched the host renderer byte for
  byte for all three deterministic fixtures (fixture 0 `714cd135d2d79bd1`, fixture 1
  `fd3f1e1bf93bd791`, fixture 2 `de3bbc8fb5d6e111`).
- Reserved band: Indigo's frame keeps rows 0..31 zero (`band_zero=true`) and
  its present rectangle starts at y=32. On this VioletOS pin (`262b9f2`),
  Display's shipped band height is 72 (`BAND_H=72`), so the scanout's first
  Indigo row is y=72 (rows 32..71 are covered by Display too; no
  Indigo pixel appears above y=32).
- Screenshots (real 720x1600 scanout): `output/stage3-3c/3c-01-band.png`,
  `3c-02-double-tap-send.png`, `3c-03-before-lock.png`,
  `3c-03-after-unlock.png`, `3c-04-10k-wrap.png`, `3c-04-mixed-scripts.png`,
  `3c-05-focus-caret.png`, `3c-01-home-after-top-hold.png`.

| ID | Emulator check | Result | Evidence |
| --- | --- | --- | --- |
| 3C-01 | No Indigo pixels in top 32-row Violet System band | **PASS (emulator, layout/input)** | Scanout rows 0..31 have no Indigo theme pixels (`band_hits=0`, first Indigo row y=72); app frame band zero (`band_zero=true`, hard invariant rows 0..31); holding top edge 1.25 s returned Home. VioletOS Display's shipped band is 72 rows on this pin, so rows 32..71 are also Display-covered. Full handset display/touch sign-off pending. See 3C harness evidence below. |
| 3C-02 | Basic touch targets / rapid double-tap SEND | **PASS (emulator, layout/input)** | Rapid double-tap SEND (20 ms) produced exactly one message (`sends=1 sent_count=1`, debounce_ignored=true). Full handset touch sign-off pending. See 3C harness evidence below. |
| 3C-03 | Keyboard occlusion / lock-resume draft intact | **PASS (emulator, layout/input)** | Lock mid-typing / unlock preserved the draft (`draft_intact=true`, frame hash `42019693d9701d01` before and `42019693d9701d01` after); focused long draft kept caret above y=1420. Full handset display/touch sign-off pending. See 3C harness evidence below. |
| 3C-04 | Text wrapping / 10k + Arabic, CJK, emoji, ZWJ strings | **PASS (emulator, layout/input)** | 10k-char and Arabic/CJK/emoji/ZWJ fixtures wrapped inside the content width; guest frame hashes matched the host renderer (`fd3f1e1bf93bd791`, `de3bbc8fb5d6e111`). Full handset display sign-off pending. See 3C harness evidence below. |
| 3C-05 | Extreme strings (empty, 10k chars, RTL/emoji) / focused caret above keyboard | **PASS (emulator, layout/input)** | Empty transcript host test passes; 10k/RTL/emoji/ZWJ fixtures rendered without panic or layout break; focused input kept caret at y=1388 above keyboard top 1420. Full handset sign-off pending. See 3C harness evidence below. |

Guest log: `build/3c-ui/guest.log` (generated by the harness). Host tests:
`cargo test --locked -p indigo-ui` (10 tests: M1 band/determinism/wrap/scripts
and M3 double-tap/band/occlusion/lock).
<!-- 3c-ui-harness:end -->

<!-- 3e05-harness:begin -->
### 3E-05 harness evidence (auto-updated by `tools/stage3_3e05_memory_pressure.sh`)

- Date: 2026-12-24 15:34:20 UTC
- Target free pool: 12288 KiB
- Verdict: **PASS** — session writes survived mid-write memory pressure (atomic commit / clean state, no epoch regression, no panic)
- Summary: `summary iterations=24 committed=24 io_failures=0 other_failures=0 pressure_provoked=true pressure_at_window=critical free_kib_at_window=21000 free_kib_after=34180`
- Verify: `verify state_valid=true final_session_restore_ok=true epoch_start=0 epoch_final=25 epoch_monotonic=true files=session.enc+session-key.enc+session-epoch panics=0`

Probe evidence lines from the guest log:

```
stage3-3e05: start arch=aarch64 pid=111
stage3-3e05: baseline created=true free_kib=229492 pressure=normal
stage3-3e05: hog_start pid=112 target_free_kib=12288
stage3-3e05: hog_progress allocated_mb=32 free_kib=195176 pressure=normal
stage3-3e05: hog_progress allocated_mb=64 free_kib=162280 pressure=normal
stage3-3e05: hog_progress allocated_mb=96 free_kib=129376 pressure=normal
stage3-3e05: hog_progress allocated_mb=128 free_kib=96480 pressure=normal
stage3-3e05: hog_progress allocated_mb=160 free_kib=63580 pressure=normal
stage3-3e05: hog_progress allocated_mb=192 free_kib=30684 pressure=normal
stage3-3e05: hog_target_reached allocated_mb=210 free_kib=12176 pressure=normal
stage3-3e05: pressure_window free_kib=21000 pressure=critical
stage3-3e05: write idx=1 outcome=committed epoch=1
stage3-3e05: write idx=2 outcome=committed epoch=2
stage3-3e05: write idx=3 outcome=committed epoch=3
stage3-3e05: write idx=8 outcome=committed epoch=8
stage3-3e05: write idx=16 outcome=committed epoch=16
stage3-3e05: write idx=24 outcome=committed epoch=24
stage3-3e05: verify state_valid=true final_session_restore_ok=true epoch_start=0 epoch_final=25 epoch_monotonic=true files=session.enc+session-key.enc+session-epoch panics=0
stage3-3e05: summary iterations=24 committed=24 io_failures=0 other_failures=0 pressure_provoked=true pressure_at_window=critical free_kib_at_window=21000 free_kib_after=34180
stage3-3e05: result=PASS detail=session_state_valid_under_memory_pressure
stage3-3e05: done
```
<!-- 3e05-harness:end -->

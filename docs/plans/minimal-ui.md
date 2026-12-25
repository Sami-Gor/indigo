# Minimal UI plan for Gate 3C

Status: **M1–M3 implemented for the emulator layout/input milestone.**
3C-01..05 are recorded as **PASS (emulator, layout/input)** in
[`output/stage3-emulator-results.md`](../../output/stage3-emulator-results.md)
with reproducible evidence and screenshots under `output/stage3-3c/`.
The emulator evidence renders deterministic fixture view models. The live
protocol v3 UI IPC path (core `ViewModel` publisher + typed command handler;
UI client, state update and command emitter) is implemented, host-tested and
exercised as two separate processes in the AArch64 QEMU emulator journey
(`tools/run_live_ipc_e2e.py`, L1..L5); hardware validation is not yet done.
**Full Gate 3C remains OPEN pending handset touch/display/frame-budget
sign-off, and Gate 3D remains OPEN pending a handset.** Emulator evidence
alone does not close either gate.

## Goal

Build the smallest real framebuffer UI that exercises Gate 3C's five layout
and input checks on the VioletOS AArch64 emulator:

- **3C-01** — no Indigo pixels in the top 32-row Violet System band; hold
  top edge returns Home.
- **3C-02** — touch targets hit correctly; rapid double-tap SEND sends once.
- **3C-03** — keyboard does not occlude the focused input; lock/resume keeps
  the draft intact.
- **3C-04** — text wraps inside its layout box, including 10k chars and
  mixed Arabic/CJK/emoji/ZWJ input.
- **3C-05** — extreme strings (empty, 10k chars, RTL/emoji) never crash
  layout; focused caret stays above the keyboard.

## Non-goals

- Full messaging UX (room list, timeline, composer flows, login screens).
- Theming switches, animation or transitions (fixed deterministic dark theme).
- Networking changes of any kind (no new sockets, no `protocol.rs` changes,
  no `indigo-core`/`indigo-net` logic changes).
- Crypto, store or session changes; the UI never handles plaintext message
  bodies beyond the sanitized view model it is given.
- A general-purpose text editor or IME; only the minimum keyboard surface
  needed to test occlusion and input.
- Live `indigo-core` ↔ `indigo-ui` IPC wiring in the 3C fixture harness: the
  live path is implemented, host-tested and exercised as two separate
  processes in the AArch64 QEMU emulator journey (`indigo-core/src/ui_ipc.rs`,
  `indigo-ui/src/ipc.rs`, `tools/run_live_ipc_e2e.py`), but the 3C emulator
  harness still runs deterministic fixtures and hardware validation remains
  open.

## Implemented interface: indigo-ui ↔ indigo-core

`indigo-ui` stays a pure presentation crate: no sockets, no keys, no
`/data/indigo-core` access, no background threads beyond the render loop.

**Shared view model (`indigo-view-model/src/lib.rs`, serde-serializable;
`indigo-ui/src/view.rs` re-exports it):**

```rust
pub struct ViewModel {
    pub status: Status,          // Offline | Connecting | Online | Error
    pub transcript: Vec<Line>,   // already-wrapped-or-to-be-wrapped display lines
    pub draft: String,           // current input buffer
    pub cursor: usize,           // char index into draft
    pub banner: Option<String>,  // transient error/notice
}
pub struct Line { pub text: String, pub kind: LineKind } // Incoming | Outgoing | System
```

- The shared types live in the leaf crate `indigo-view-model`, which has only
  `serde`/`serde_json` dependencies; both `indigo-core` and `indigo-ui` depend
  on it, so default `indigo-core` builds have no dependency on `indigo-ui`.
  The test-only `e2e-proof` feature still enables the existing Stage 3 E2E UI
  module.
- `ViewModel::to_bounded_json_bytes` / `from_bounded_json_bytes` enforce the
  live IPC caps (≤ 65,536 bytes, ≤ 64 lines, ≤ 32,768 bytes/line, ≤ 16,384
  draft, ≤ 512 banner) and `UiCommand` carries typed `SendMessage` /
  `VerifyDevice` / `Redact` commands with bounded fields. The serialized bytes
  travel in a 10-byte UI envelope (`seq u64 BE || kind u16 BE`) inside the
  existing bounded `MSG_SYNC_BATCH` protocol v3 message
  (`protocol.rs` stays byte-identical in `indigo-core` and `indigo-net`); the
  UI channel is `/dev/violet/ipc/connect/indigo-core` ↔
  `/dev/violet/ipc/listen/indigo-core` with mutual manifest grants. Malformed,
  oversized, replayed, unknown or wrong-direction messages fail closed;
  bounded queues/backpressure (core publisher 4, core command queue 8, UI
  outbound queue 16) and `Zeroizing` command/envelope/frame buffers apply. The
  3C fixture app still renders deterministic fixture view models; the
  two-process live-IPC AArch64 QEMU journey (`tools/run_live_ipc_e2e.py`,
  L1..L5) uses a feature-gated `indigo-ui-live` proof binary as its own
  process (emulator only; hardware unverified).
- **Single read-only core accessor:** `indigo_core::view::view_model(machine,
  queue, backoff) -> ViewModel` derives a bounded, sanitized snapshot from
  existing core state — identity presence booleans, outbound queue length, and
  sync backoff attempt count/degraded flag, rendered as static system lines.
  It never exposes keys, cipher state, the access token, user/device
  identifiers, room IDs or message plaintext. This is the only additive
  view-model surface in `indigo-core` (its stage manifest keeps no caps, no
  `Cap::Net` and only `ipc: connect indigo-net`; the staged live UI manifest
  under `stage3-live-apps/` adds `ipc: accept indigo-ui`).

## VioletOS integration

- **App surface.** An open app maps the 720 × 1600 BGRA8888 surface through
  `/dev/violet/screen`, draws directly into it, and writes a 24-byte
  `PresentRect { x: 0, y: 32, width: 720, height: 1568, ... }`. The Open
  Runtime copies presented rows to Display; the app writes no rows `0..31`.
- **Reserved band invariant.** Indigo's own frame keeps rows `0..31` zero:
  `Frame::set_pixel` refuses `y < 32`, `Frame::fill` clips to `y >= 32`,
  `render` asserts `band_is_zero()`, and `render_m1.rs` tests 20 seeded view
  models plus every fixture. Touches with `y < 32` are rejected by `UiState`
  before hit-testing. On the pinned VioletOS (`262b9f2`), Display's shipped
  band height is 72 (`BAND_H=72`), so the scanout's first Indigo row is y=72;
  rows 32..71 are also Display-covered while Indigo still never writes above
  y=32 and lays out from y=32 as specified.
  Holding the top edge for one second returns Home in Display.
- **Layout regions (output pixels, 720 × 1600):**

  | y range | Region |
  | --- | --- |
  | `0..32` | reserved Violet System band (never written) |
  | `32..120` | status bar (status text left, banner right) |
  | `120..130` | hairline divider |
  | `130..1180` | transcript (wrapped lines, newest pinned to bottom) |
  | `1180..1420` | input area (draft, caret, 2-line grow max, SEND button `600,1320,96,72`) |
  | `1420..1600` | on-screen keypad (8 × 4 keys: A–Z, SPACE, DEL; `84 × 40` px keys) |

- **Text and font.** Bundled 5×7 bitmap font at scale 2 (10 × 14 px glyphs,
  12 px ASCII advance, 16 px fallback advance); no system font files are read.
  Practical grapheme-cluster wrapping (combining marks, variation selectors,
  skin tones, tag sequences, keycaps, ZWJ and regional-indicator pairs) at
  width `720 - 2*24 = 672` px handles empty, 10k-char, Arabic, CJK, emoji and
  ZWJ text; non-ASCII glyphs draw a deterministic fallback box (no shaping or
  bidi reordering is promised).
- **Determinism.** Fixed dark palette, no time-based animation; same view
  model and theme produce identical pixels and 64-bit FNV-1a `frame_hash`.
- **Input and keyboard.** `indigo-ui/src/input.rs` maps touches to hit
  regions, rejects `y < 32`, coalesces taps within 40 ms and within 8 px of
  the previous tap (ghost-tap suppression), and keeps one send per confirmed
  tap. The on-screen keypad occupies `y 1420..1600`; the input layout scrolls
  the draft window so the caret line stays visible and the caret rect stays
  above y=1420 for long drafts. Lock/focus-loss/resume preserves draft,
  cursor and transcript.
- **Manifest and Home.** `stage3-apps/indigo-ui/manifest.txt` requests no
  capabilities (`caps:` empty; no network, no keys, no `/data`) and no IPC
  grant (the 3C fixture image packages indigo-ui alone). The staged live UI
  manifest pair (`stage3-live-apps/indigo-ui/manifest.txt` +
  `stage3-live-apps/indigo-core/manifest.txt`) adds only the mutual
  capability-scoped `ipc: connect indigo-core` / `ipc: accept indigo-ui`
  grants and is packaged into the two-process live-IPC QEMU image
  (emulator only). The
  documented test-only Home visibility patch
  (`patches/violetos-test-stage1.patch`) adds `indigo-ui` to Home's lists so
  the emulator can launch it as an open app.
- **Render loop.** The app polls `/dev/violet/events` with a 33 ms idle wait
  budget (target ≥ 30 Hz loop, no busy spin), drains queued events, and
  presents at most one frame per event burst.

## Test hooks

- **Status bar tap** cycles three deterministic fixtures: 0 = normal view,
  1 = 10,000-char incoming + 120-char draft (wrapping), 2 = Arabic/CJK/emoji/
  ZWJ mixed scripts.
- **Keypad taps** insert characters / backspace; **SEND** sends once;
  **power key** produces screen-off focus loss / screen-on focus gain;
  **holding the top band** returns Home.
- **Emulator harness:** `tools/stage3_3c_ui_emulator.sh` builds `indigo-ui`
  for `aarch64-unknown-linux-musl`, packages it into the VioletOS image,
  boots QEMU with a scripted viewer, compares every guest `frame_hash`
  against the host renderer, captures real scanout PNG screenshots, and
  records results in `output/stage3-emulator-results.md`.
- **Host tests:** `indigo-ui/tests/render_m1.rs` (band, determinism, empty
  transcript, 10k wrap, emoji/CJK/RTL — 5 tests) and
  `indigo-ui/tests/input_m3.rs` (double-tap single send, band touch ignored,
  keyboard occlusion, lock/resume, fixtures — 5 tests).
- **Emulator results (recorded as "PASS (emulator, layout/input)"):**

  | ID | Emulator result | Key evidence |
  | --- | --- | --- |
  | 3C-01 | PASS | fixture view models; scanout rows 0..31 `band_hits=0`, first Indigo row y=72; frame `band_zero=true`; top hold 1.25 s → Home; full handset sign-off pending |
  | 3C-02 | PASS | fixture view models; 20 ms double-tap SEND → one send (`sends=1 sent_count=1`, debounce ignored second tap at dt≈8 ms); full handset sign-off pending |
  | 3C-03 | PASS | fixture view models; focus lost/gained around screen off/on: `draft_intact=true`, identical frame hash before/after; full handset sign-off pending |
  | 3C-04 | PASS | fixture view models; 10k fixture and mixed Arabic/CJK/emoji/ZWJ fixture hashes match host renderer; no layout break; full handset sign-off pending |
  | 3C-05 | PASS | fixture view models; long draft 121 chars focused: caret at y=1388 < keyboard top 1420; full handset sign-off pending |

## Milestones

- [x] **M1 — framebuffer + band test.** Real `/apps/indigo-ui` open app on
  the AArch64 emulator; maps/presents `/dev/violet/screen` below row 32;
  3C-01 automated on host and emulator.
- [x] **M2 — text wrap + extreme strings.** Pure layout/wrap module, bundled
  font, deterministic fixtures, and rendering of wrapped transcript/input;
  3C-04/3C-05 pass with no panics and bounded layout.
- [x] **M3 — keyboard occlusion + touch.** On-screen keypad, hit-testing,
  40 ms/8 px debounce, occlusion/scroll keeping caret above 1420, lock/resume
  state preservation; 3C-02/3C-03 automated; all five cases driven by
  `tools/stage3_3c_ui_emulator.sh` with logs/frame hashes/screenshots.

## Definition of done for 3C-closable

- [x] `indigo-ui` is a real VioletOS open app on the AArch64 emulator:
      `/dev/violet/screen` present and `/dev/violet/events` touch input work.
- [x] **3C-01:** zero Indigo pixels in rows 0..31 of the frame/scanout;
      present starts at y=32; touches starting in the band never reach the
      app; holding the band returns Home.
- [x] **3C-02:** keypad/status/SEND targets are hit-tested; a synthetic tap
      produces the expected typed event; rapid double-tap SEND produces one
      send event; band touches produce none.
- [x] **3C-03:** with the keyboard visible the focused draft stays above the
      keyboard (caret y < 1420); key taps reach the input; lock/resume
      preserves the draft intact.
- [x] **3C-04:** deterministic wrap fixtures stay inside the content rect
      (long word, spaces, CJK/punctuation, 10k chars).
- [x] **3C-05:** empty, 10,000-char, RTL, emoji/ZWJ and combining-mark inputs
      produce bounded layout with no panic, crash, or runaway memory.
- [x] All five cases have reproducible emulator evidence (logs in
      `output/`, screenshots in `output/stage3-3c/`, harness
      `tools/stage3_3c_ui_emulator.sh`) and host unit tests.
- [x] No networking or `indigo-core`/`indigo-net` protocol changes
      (`protocol.rs` identical; `indigo-core` offline gate passes; core/net
      suites unchanged at 97/37).
- [ ] **Handset sign-off:** touch, display and frame-budget checks are
      repeated on a physical handset (XT2163DL or XT2413-2) and recorded.
      Gate 3C stays openly pending until that sign-off exists; emulator
      results alone cannot close it.

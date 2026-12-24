# Minimal UI plan for Gate 3C

Status: plan only — no UI implementation exists in this build (`indigo-ui` is
still the empty shell, `SHELL_STAGE = "stage0-shell"`). Gate 3C stays pending
until the stub below exists, its emulator checks pass, **and** a handset
touch/display/frame-budget sign-off is recorded.

## Goal

Build the smallest framebuffer UI that can actually exercise Gate 3C's five
layout checks on the VioletOS AArch64 emulator:

- **3C-01** — no Indigo pixels in the top 32-row Violet System band.
- **3C-02** — basic touch targets are reachable and hit correctly.
- **3C-03** — the keyboard does not occlude the focused input.
- **3C-04** — text wraps inside its layout box.
- **3C-05** — extreme strings (empty, 10k chars, RTL/emoji) never crash layout.

The stub renders a single deterministic screen (a status line, a text field, a
wrapped text block, and a few labelled buttons) and nothing else. It exists to
prove compositor boundary, coordinates, hit-testing, wrapping and input
handling before product UI work starts.

## Non-goals

- Full messaging UX (room list, timeline, composer flows, login screens).
- Theming, dark/light palettes, animation or transitions.
- Networking changes of any kind (no new sockets, no `indigo-core` protocol
  changes, no `indigo-net` changes).
- Crypto, store or session changes; the stub never handles plaintext message
  bodies or keys beyond the sanitized view model it is given.
- A general-purpose text editor or IME; only the minimum keyboard surface
  needed to test occlusion.

## Interface: indigo-ui ↔ indigo-core

`indigo-ui` stays a pure presentation crate: no network, no filesystem, no
crypto. All state crosses a small typed boundary owned by `indigo-ui`:

**View model (core → UI, read-only snapshot):**

- `UiViewModel` — sanitized, already-decrypted display data only:
  - `screen: ScreenId` (`Welcome`, `Stub3c`, …);
  - `title: String` (the text VioletOS shows in the 32-row band via
    `SCREEN_SYNC`; bounded and single-line);
  - `status_line: String`;
  - `text_blocks: Vec<TextBlock>` — `{ id, text, wrap_mode, max_lines,
    style }`, already capped by core;
  - `input: InputState` — `{ field_id, label, value, caret, focused }`;
  - `buttons: Vec<Button>` — `{ id, label, enabled, rect }` (logical layout
    rects inside the content area);
  - `keyboard: Option<KeyboardState>` — `{ visible, layout, active_key }`;
  - `revision: u64` — monotonic view-model revision.
- View models are bounded (max string length, max block/button count) and
  redacted: no room IDs, user IDs, tokens, keys or message bodies.

**Input events (UI → core, typed commands):**

- `UiEvent::Tap { x: u32, y: u32 }` — output-pixel coordinates (already
  excluding the band; see layout below).
- `UiEvent::Key { code: KeyCode }` / `UiEvent::Text { ch: char }`;
- `UiEvent::Back` / `UiEvent::Home` (the runtime's `EV_HOME` path);
- `UiEvent::FocusLost` / `UiEvent::LowMemory` (passed through for later).

Core maps these to its own typed commands (never raw pointers or strings from
the OS), and replies with a fresh `UiViewModel` and a redraw trigger.

**Redraw triggers (core → UI):**

- `RedrawTrigger::Revision(u64)` — new view-model revision to present;
- `RedrawTrigger::Resize { width, height }` — surface geometry changed;
- `RedrawTrigger::KeyboardVisibility(bool)` — keyboard shown/hidden (re-layout
  and keep the focused field visible);
- `RedrawTrigger::FrameTick` — optional 1 Hz clock/status refresh.
- UI coalesces triggers and presents at most one frame per trigger burst; no
  animation loop is required for the stub.

## VioletOS integration

- **App surface.** An open app maps the two 720 × 1600 BGRA8888 surfaces
  through `/dev/violet/screen` and presents rectangles (`write` of a
  `PresentRect`) into its surface; the Open Runtime copies them into Display's
  own surfaces. Coordinates are output pixels on the 720 × 1600 scanout.
- **Top 32-row band rule.** Rows `0..31` of the 720 × 1600 screen belong to
  Display: the app's title (from the image's `/apps/.home` title / the
  `SCREEN_SYNC` name), the `MIC`/`CAM` indicators, and `VIOLET SYSTEM` when
  system UI is up. No present reaches those rows, and a touch that starts in
  them never reaches the app (a one-second hold there goes Home). Therefore:
  - Indigo's **content area is `y = 32..1599`** (720 × 1568).
  - All layout rects in the view model are expressed in content-area
    coordinates; the compositor adds `BAND_ROWS = 32` when presenting and
    clamps present rectangles to `y >= 32`.
  - The UI must never rely on painting the band; its own title/status text
    lives below row 32.
- **Touch coordinates.** Display reads the controller and hands the app only
  touch changes on rows below the band (`SCREEN_TOUCH`: down / move / up).
  Indigo translates output pixels to content coordinates by subtracting 32
  from `y`; any `y < 32` is rejected before hit-testing. Touch targets are at
  least 48 × 48 output pixels with at least 8 px spacing.
- **Keyboard.** VioletOS does not give open apps a shared IME: the trusted
  passcode pad belongs to Display, while Settings' own keyboard is private to
  Settings. The stub therefore draws its own minimal keyboard surface as part
  of Indigo's frame, anchored to the bottom of the content area (e.g. 720 ×
  360 output pixels, `y = 1240..1599`). Occlusion logic keeps the focused
  field fully above the keyboard top (scroll or reposition), and tap events on
  keyboard keys are hit-tested in the same coordinate space.
- **Manifest.** No new capabilities; `indigo-ui` runs as an open app with only
  screen/touch access (`why:` documents 3C test layout only). Home tile uses
  the standard app grid; the stub adds no other runtime permissions.

## Test hooks: how each 3C case is driven

All cases run against a deterministic `--stub` mode with fixed fixtures and a
synthetic touch/key driver (the same RAM/log + touch-event harness used by the
existing QEMU stage runners):

- **3C-01 (band boundary).** `--stub 3c-01` paints a solid test pattern across
  the whole surface request, including a marker row at `y = 32`. The harness
  captures the scanout/RAM framebuffer after present and asserts rows `0..31`
  are identical to the baseline band (display-owned) with zero Indigo pixels,
  and the first non-band pixel appears at row 32. A synthetic touch starting
  at `y < 32` must produce no `UiEvent::Tap`.
- **3C-02 (touch targets).** `--stub 3c-02` shows a vertical stack of ≥ 4
  labelled buttons (each ≥ 48 × 48 px, ≥ 8 px apart). The driver taps each
  centre and just outside each edge; assertions: expected button event fires
  exactly once per inside tap, zero events outside, and buttons never overlap.
  Hit-testing is a pure function over layout rects so it is also host-tested.
- **3C-03 (keyboard occlusion).** `--stub 3c-03` shows the focused text field
  and the keyboard simultaneously. Assertions: the field rect does not
  intersect the keyboard rect; when the keyboard is shown the layout scrolls
  the field fully into view; synthetic key taps append characters at the
  caret; hiding the keyboard restores the non-occluded layout.
- **3C-04 (text wrap).** `--stub 3c-04` renders fixed strings at the content
  width (720 minus margins): long unbroken word, spaces, mixed punctuation and
  CJK. The layout function returns line boxes; golden assertions check each
  line stays within the content rect and wraps at the expected boundary.
- **3C-05 (extreme strings).** `--stub 3c-05` feeds: empty string, 10,000
  ASCII chars, 10,000 mixed chars, Arabic/Hebrew RTL text, emoji with ZWJ and
  skin-tone sequences, combining marks, and bidi override controls. Assertions:
  no panic/abort, bounded line count and memory, output clipped with ellipsis
  inside the rect, and the stub stays responsive to taps. The same fixtures
  run as host unit tests for the pure layout function.

Every case also runs as host tests on the pure layout/hit-test/wrap functions;
the emulator run is the integration proof of compositor, band and touch
coordinates.

## Milestones

- **M1 — blank framebuffer + band test.** Package the stub as an open app
  (`/apps/indigo-ui`), map/present a blank content frame through the real
  `/dev/violet/screen` path below row 32, and automate 3C-01 (scanout rows
  0..31 untouched; touches on the band ignored). Exit: 3C-01 automated on the
  AArch64 emulator.
- **M2 — text wrap + extreme strings.** Add the pure layout/wrap module, the
  fixed fixtures, and rendering of wrapped blocks on the stub. Automate 3C-04
  and 3C-05 on host and emulator. Exit: 3C-04/3C-05 pass with no panics and
  bounded memory.
- **M3 — keyboard occlusion + touch.** Add the minimal keyboard surface and
  button stack, synthetic tap/key injection, occlusion/scroll logic, and
  automate 3C-02 and 3C-03. Exit: all five layout checks driven by one
  reproducible emulator script, with logs/evidence recorded.

## Definition of done for 3C-closable

- [ ] `indigo-ui` stub is a real VioletOS open app on the AArch64 emulator:
      `/dev/violet/screen` present and `/dev/violet/events` touch input work.
- [ ] **3C-01:** zero Indigo pixels in rows 0..31 of the scanout; content
      starts at row 32; touches starting in the band never reach the app.
- [ ] **3C-02:** every touch target is ≥ 48 × 48 px, non-overlapping, and a
      synthetic tap produces exactly one typed event; misses produce none.
- [ ] **3C-03:** with the keyboard visible the focused field stays fully
      visible above the keyboard; key taps reach the input; hiding the keyboard
      restores layout.
- [ ] **3C-04:** deterministic wrap fixtures stay inside the content rect with
      expected line breaks (long word, spaces, CJK/punctuation).
- [ ] **3C-05:** empty, 10,000-char, RTL, emoji/ZWJ and combining-mark inputs
      produce bounded layout with no panic, crash, or runaway memory.
- [ ] All five cases have reproducible emulator evidence (logs saved in
      `output/`) and host unit tests for the pure layout functions.
- [ ] No networking or `indigo-core`/`indigo-net` protocol changes.
- [ ] **Handset sign-off:** touch, display and frame-budget checks are
      repeated on a physical handset (XT2163DL or XT2413-2) and recorded. Gate
      3C stays openly pending until that sign-off exists; emulator results
      alone cannot close it.

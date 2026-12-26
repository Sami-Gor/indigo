# Rust migration audit: maximum Rust without losing returns

Audit date: 2026-12-25
Indigo base: `1ff3d0eab550613c9795a73319c388d26f8796b1` (`main`, after PR #19)
Pinned VioletOS reference: `262b9f2ac2a462dc34b758f72cc566b5e422dd0c` (`violetos-pin.txt`)
Scope: audit only — no code or file moves; this document is the only change.

**Guiding rule:** port things where Rust removes a real risk (memory safety,
parsing of untrusted input, secrets/privilege handling) or a real maintenance
pain (duplicated logic, fragile shell/awk, two toolchains for one job). Leave
thin CI/shell glue, proven journey harnesses, and upstream pinned code alone
unless there is a concrete payoff.

## 1. Inventory of non-Rust code

### 1.1 Measurement method

All figures are physical lines (`\n`-counted) in **git-tracked files** at the
commits above, including comments and blank lines; binaries and generated
`Cargo.lock` are excluded from the code totals. `vendor/` is reported
separately. VioletOS is the pinned external checkout; its local working tree
carries the test-only Home-visibility patch applied by Indigo packaging
scripts, which is **not** part of the pin and is excluded from these counts.
Line counts were produced with `git ls-files` + a small Python line counter.

### 1.2 Indigo repository (in-repo)

| Area | Files | LOC | Where / what | Callers | Security sensitivity |
| --- | ---: | ---: | --- | --- | --- |
| Stage 3 E2E + live-IPC Python runners | 3 | 2,089 | `tools/run_stage3_e2e.py` 902, `tools/run_live_ipc_e2e.py` 561, `tools/e2e/guest.py` 626. Includes 602 lines of embedded Python viewer scripts (`run_stage3_e2e.py` 407, `run_live_ipc_e2e.py` 152, `guest.py` 43). | CI `.github/workflows/stage3-e2e.yml`; local dev; `run_stage3_e2e.py` also invokes `scripts/test-homeserver-prepare.py` via `importlib` and spawns `test-homeserver-tls-proxy.py` for the untrusted-CA proxy. | Medium: parses guest-generated log/CPIO/manifests, reads throwaway credentials/canary and scans logs for leaks, launches a local untrusted-CA TLS proxy, maps guest RAM fixture pages. No production privilege; mostly orchestration plus light parsing. |
| Test homeserver Python | 8 | 1,588 | `scripts/test-homeserver-{prepare,check,register,probe,test-config,cp3-protocol,cp4-verify,tls-proxy}.py` (359+138+109+271+229+143+207+132). | CI `stage3-e2e.yml` (start/test-config/stop); xtask `start.rs` spawns prepare/tls-proxy/register/check; `run_stage3_e2e.py` imports prepare + spawns tls-proxy; local runbooks. | **High:** generates throwaway accounts/secrets/passphrases (0600 files, umask 077), local CA/server private keys, TLS termination proxy parsing network bytes, TLS/HTTP clients handling access tokens and server JSON; must never log secrets. |
| Root legacy Python runners | 6 | 909 | `run_probe.py` 135, `run_stage1.py` 87, `run_stage2_cp1.py` 89, `run_stage2_cp2.py` 203, `run_stage2_cp3.py` 190, `run_stage2_cp4.py` 205. | No CI caller; superseded by `cargo xtask probe\|stage1\|stage2-cp1..cp4` (`xtask/src/runner.rs` + `stage_scripts.rs`); README says they remain “until the stage workflows are switched to xtask”. | Low–medium: duplicate of xtask log assertions/secret scans; stale duplication risk, no production privilege. |
| Test homeserver shell | 2 | 348 | `scripts/test-homeserver-start.sh` 273, `scripts/test-homeserver-stop.sh` 75. | CI `stage3-e2e.yml`; xtask `start.rs` calls stop.sh and duplicates start.sh in Rust; local runbooks. | **High:** orchestrates secret/state directory permissions, Docker/synapse/conduit processes, TLS proxy, PID/docker cleanup (`--purge` path guard). |
| Stage 3 E2E/live-IPC build+package shell | 4 | 240 | `scripts/build-stage3-e2e-aarch64.sh` 68, `scripts/build-stage3-live-ipc-aarch64.sh` 68, `scripts/package-stage3-e2e-aarch64.sh` 52, `scripts/package-stage3-live-ipc-aarch64.sh` 52. | CI `stage3-e2e.yml`; `run_stage3_e2e.py` / `run_live_ipc_e2e.py` auto-build; README/local. | Medium: linker/RUSTFLAGS/relro recipe, test-only VioletOS Home patch, injects test CA/test-config (0600) and live-IPC manifests into image; test images only. |
| Legacy build/package shell (already in xtask) | 11 | 336 | Build probe/stage1/cp1..cp4 (213) + package probe/stage1/cp2..cp4 (123) under `scripts/`. | README/local; `cargo xtask build`/`package` ports them and notes shell scripts stay alongside for byte comparison. | Low–medium: same build recipe duplication; no CI caller. |
| Reproducible-build CI shell | 4 | 469 | `scripts/ci/build-stage1-reproducible.sh` 177, `musl-sysroot-env.sh` 144, `rustc-repro-wrapper.sh` 135, `build-stage1-in-container.sh` 13. | `Dockerfile` entrypoint; `docs/ci-reproducibility.md`; local macOS/container builds. | Medium–high for supply-chain reproducibility: pins LLVM/clang 18.1.8, sysroot hashes, path remaps, `SOURCE_DATE_EPOCH`, `.comment` stripping. |
| Core-offline guard shell | 1 | 180 | `tools/check_core_offline.sh`: `cargo tree` parse + awk source scan with 5 exact pinned probe ranges. | CI `indigo-arm64-ci.yml`; `CONTRIBUTING.md`; local. | **High as a guardrail:** enforces the “indigo-core never opens a socket / never depends on network crates” invariant; fragile text/awk parsing is the risk (false negatives/portability), not memory safety. |
| Public-hygiene shell + hook | 2 | 104 | `tools/check_public_hygiene.sh` 101, `.githooks/pre-commit` 3. | CI `public-hygiene.yml` (`tree`), local, optional git hook (`staged`). | Medium: scans secret-shaped strings, host home paths, suspicious filenames, embedded paths in binaries; thin `git grep`/`file`/`strings` glue. |
| Secret-scan shell | 1 | 36 | `tools/scan_secrets.sh`: Docker wrapper around pinned `gitleaks:v8.28.0` (`history`/`tree`). | Local dev (CI `secret-scan.yml` calls the same gitleaks container directly). | Medium as a control, but it is a 36-line wrapper around a proven external scanner. |
| Stage 3C / 3E-05 emulator evidence harnesses | 2 | 1,429 | `tools/stage3_3c_ui_emulator.sh` 744 (574 lines embedded Python), `tools/stage3_3e05_memory_pressure.sh` 685 (303 lines embedded Rust probe + 225 lines embedded Python). | Manual/local evidence generation; rewrites `output/stage3-emulator-results.md`; not CI. | Low: emulator fixtures/evidence, no secrets/production boundary; touches documented evidence markdown. |
| Stage 3 HIL stub | 1 | 147 | `tools/run_stage3_hil.py`: device detection + bench checklist, always SKIP/READY without auto-PASS. | Local/manual; README. | Low: no privileged actions; never marks handset gates pass. |
| GitHub workflows / CI glue | 4 | 595 | `.github/workflows/indigo-arm64-ci.yml` 368, `stage3-e2e.yml` 188, `secret-scan.yml` 25, `public-hygiene.yml` 14 (plus 5 non-code `.github` templates/FUNDING files, 155 lines). | GitHub Actions. | Medium: contains inline bash checks (e.g. protocol byte-equality), toolchain installs, artifact handling; standard CI glue. |
| Container build glue | 1 | 135 | `Dockerfile` 135 (plus `.dockerignore` 19 non-code). | Local/container reproducible Stage 1 environment. | Medium: pinned LLVM/Rust/musl/relro hashes; layer/apt pinning is documented as non-snapshot-pinned. |
| Config, manifests, patches | 26 | 596 | Own TOML 9 files/186 (incl. workspace/crate manifests, toolchain), `.gitleaksignore` 1/2, `patches/` 2/111 (test-only VioletOS Home patch), app/manifest `.txt` 13/26, `vendor/matrix-sdk-sqlite/Cargo.toml` 1/271; generated `Cargo.lock` 2,823 excluded. | Cargo, build/package scripts, CI, VioletOS test packaging. | Mostly declarative; manifests define IPC grants/caps (security-relevant but tiny and reviewed). |
| Vendored SQL migrations | 59 | 965 | `vendor/matrix-sdk-sqlite/migrations/**` (upstream Matrix SDK schema). | Compiled into `matrix-sdk-sqlite` dependency. | Third-party data schema; do not touch. |
| **Totals for Python + Shell + CI/container code** | — | — | **Python 4,733 / 18 files** (909 root + 2,236 tools + 1,588 scripts); **Shell 3,142 / 27 files** (1,746 tools + 1,393 scripts + 3 hook); workflows 595; Dockerfile 135. | | |
| C / assembly (Indigo tracked) | 0 | 0 | None. | — | — |
| JavaScript/TypeScript (Indigo tracked) | 0 | 0 | None. | — | — |

### 1.3 Pinned VioletOS (external, read-only dependency)

VioletOS is already overwhelmingly Rust; non-Rust is concentrated in
host-side test/build tooling, handset board/loader C, and companion tooling:

| Language / surface | Files | LOC | Notes |
| --- | ---: | ---: | --- |
| Rust | 644 | 382,081 | Most services, Open Runtime, compositor, apps, board models. |
| Python | 413 | 108,885 | See breakdown below. |
| C / assembly | 215 | 69,534 | See breakdown below. |
| JavaScript/TypeScript | 23 | 8,375 | Mostly companion macOS taste-reference canvases (~6.3k repeated) and voice bridge; outside Indigo CI. |
| Shell | 26 | 1,316 | Includes `tests/integration/run.sh` 67, companion build/release scripts, runtime verify shards, host test helpers. |
| Makefile / CI workflows | 1 + 3 | 387 + 366 | `Makefile`; VioletOS GitHub workflows. |
| Other build/config (toml/json/ld/patch/etc.) | 83 | 11,074 | Board/target configs, linker scripts, manifests. |

#### VioletOS C / assembly: 69,534 LOC / 215 files

| Subsystem | Files | LOC | Security sensitivity / notes |
| --- | ---: | ---: | --- |
| Handset board targets (`targets/moto-g-play-2024` 40,471 + `targets/moto-g-pure` 9,664) | 114 | 50,135 | Highest raw risk: WLAN/QMI/modem/IPA/UFS/fastrpc/secure-monitor glue and IP/VPN/clat; `wlan/` alone 22,801; loader/fastrpc 10,429; moto-g-pure `ip/` 7,156; ~15,076 lines are test/probe files. Hardware-adjacent parsing/DMA/SMC. |
| Supervisor + procmgr + package-manager (`system/`; `system/supervisor/supervisor.c` 4,426, `suspend.h` 496, `timekeeper_thread.h` 381, `entropy_producer.c` 255; 1,239 lines tests) | 16 | 7,228 | Microkernel/supervisor glue, boot/process setup, suspend, timers, entropy broker; privilege boundary. |
| QEMU board/models/test apps (`targets/qemu` 1,469 + `targets/qemu64` 759 + `targets/mac-simulator` 46) | 24 | 2,274 | Emulator fixtures and ABI test apps; test-only risk. |
| Boot loader (`boot/loader/loader64.S` 729, `loader.c` 696, `loader.S` 182) | 3 | 1,607 | Verified-boot loader before seL4; root-of-trust boundary. |
| Services C (`services/usb-diagnostics/host` 833, touch events 339, radio TLS 306, misc) | 10 | 1,564 | Host flashing/debug tools, touch/radio/Bluetooth/storage/sentinel C edges. |
| Platform seL4 (`platform/sel4/board`, include, loader; wifi monitor/table/power/windows) | 22 | 1,455 | Entry/loader asm, memory/dts headers, SMC/power/GIC/Wi-Fi tables; privilege boundary. |
| Kernel glue (`kernel/sel4/aarch64/monitor.S` 413, `power_invoke.h` 555, `ellis_timer.h` 40) | 3 | 1,008 | Tracked glue only; upstream seL4 17.0.0 kernel C/asm is downloaded (SHA-256 pinned) and patched, not tracked/counted here. |
| Apps C (`apps/open/ladybird/src/ffshim.c` 585, `apps/lib/violet/src/mac_shim.c` 436, Python https C 44) | 3 | 1,065 | App compatibility shims. |
| Companion macOS emulator supervisor C | 2 | 904 | Desktop companion tooling, not Indigo CI. |
| Spikes (fogona-wlan, sel4 isolation/ellis) | 4 | 784 | Experimental bring-up. |
| Open Runtime C (`runtime/open/sel4.c` 316, `runtime/transport.c` 208) | 2 | 524 | seL4 IPC transport/syscall glue in Open Runtime. |
| Tools C (fake USB, emulator viewer) | 3 | 470 | Dev/test tools. |
| Integration C helpers (entropy_producer, watchdog_gate, eap_server, fogona_usb) | 4 | 327 | Test helpers; the integration scenarios themselves are Rust. |
| Remaining `src/` + `include/violet` | 5 | 189 | Small C helpers/headers. |
| **Total** | **215** | **69,534** | |

#### VioletOS Python: 108,885 LOC / 413 files (Indigo-relevant subset detailed)

Top-level split: `tools/` 56,055 (186 files), `companion/` 26,892
(76), `targets/` 12,217 (58), `benchmarks/` 5,825 (57), `image/` 2,166 (6),
`kernel/` 1,765 (6), `apps/` 1,404 (6), `services/` 933 (5), `runtime/` 541
(2), `spikes/` 481 (7), `system/` 359 (2), `platform/` 247 (2).

Surfaces Indigo CI / stage3 directly depends on:

| Surface | Files | LOC | Notes |
| --- | ---: | ---: | --- |
| Host unit-test orchestrator (`tools/run_unit_tests.py`) | 1 | 1,905 | `make test-unit` runs this via Python: 32-core DAG + compile CAS, runs all host tests; integration entropy/ipc preparation also calls it (`--integration-prep`). |
| Integration harness (`tests/integration/run.sh` + C helpers + Rust scenarios) | 1 shell + 4 C + 55 Rust | 67 + 327 + 23,731 | **Entropy/ipc test logic is already Rust** (`tests/integration/scenarios/{entropy,ipc}.rs`, 23,731 Rust LOC); only 67-line shell + `run_unit_tests.py` orchestration + 327 C helpers are non-Rust. |
| QEMU harness (`tools/run.py` 413, `tools/net_relay.py` 571, `tools/qemu_power.py` 37, `targets/qemu/home_grid.py` 228, `targets/qemu/test_system.py` 1,137) | 5 | 2,386 | Drives QEMU, guest.ram, serial relay, net relay, home grid viewer; Indigo's `guest.py` imports `tools/run.py` + `home_grid.py` through xtask/its viewer. `targets/qemu/` has 25 Python files/4,787 LOC total. |
| Image/package/signing build Python (`image/packages/`: prod 4 files/1,532 incl `sign.py` 473, `build.py` 706, `package_format.py` 265, `violet_arch.py` 88; plus tests 634; `tools/build_initfs.py` 1,174; `kernel/sel4/*.py` 1,765) | 13 | 5,105 | `make qemu-image` runs this; `sign.py` handles ECDSA P-256 publisher signatures and developer/release signing keys — the most security-sensitive Python in the pinned tree. Out of Indigo ownership. |
| Other VioletOS Python (`tools/cap_verify` 5,689; `shield-trainer` 4,548; `ui_eval` 3,657; `targets/moto-*` 5,385; companion/mac 26,892; benchmarks 5,825; rest) | ~389 | ~99,500 | Product/bench/release/companion tooling; not on Indigo CI path. |

## 2. Already-Rust baseline

### 2.1 Indigo workspace crates

| Crate | Rust files | Rust LOC | Tests (default) | Role |
| --- | ---: | ---: | ---: | --- |
| `indigo-core` | 22 | 14,744 | 116 | Crypto core, guarded encrypted store, protocol, e2e app binaries. |
| `indigo-net` | 10 | 5,141 | 40 | Network worker, egress guard, TLS 1.3, protocol copy. |
| `indigo-ui` | 14 | 3,102 | 33 (19 lib + 14 bins/tests) | Deterministic framebuffer renderer, input state, live UI IPC client. |
| `indigo-view-model` | 1 | 490 | 5 | Bounded sanitized `ViewModel` types. |
| `xtask` | 15 | 6,372 | 12 | Repo task runner (build/package/stage runners/homeserver). |
| **Workspace total** | **62** | **29,849** | **206** | Plus `vendor/matrix-sdk-sqlite` 9 files/13,392 LOC (third-party; tracked Rust total 43,241). |

### 2.2 What `xtask` already owns vs invokes

`xtask` is 6,372 LOC: stage runner + embedded scripts 2,349 (`runner.rs`
1,722, `stage_scripts.rs` 627); homeserver ports 3,448 (`check` 160, `cp3`
265, `cp4` 211, `homeserver` 185, `prepare` 531, `probe` 501, `register`
281, `start` 455, `testconfig` 409, `tlshttp` 143, `tlsproxy` 307);
`main` + `package` 575. `runner.rs` has 12 unit tests covering CLI, paths,
CPIO parsing, harness args, retries, digest/secret parsing and embedded
script generation.

| Non-Rust artifact | Rust counterpart in xtask | Actual state at `1ff3d0e` |
| --- | --- | --- |
| `run_probe.py`, `run_stage1.py`, `run_stage2_cp1..4.py` (909 LOC) | `runner.rs` + `stage_scripts.rs` | **Owned** as `cargo xtask probe\|stage1\|stage2-cp1..cp4`; root Python files remain as legacy duplicates (docs/tests refer to them as originals). Host orchestration is Rust; the generated guest viewer scripts embedded in `stage_scripts.rs` are still **Python** and are run through `python3 harness_shim.py` → VioletOS `tools/run.py` + `home_grid.py`. |
| `scripts/build-{probe,stage1,stage2-cp1..4}-aarch64.sh` (213 LOC) | `main.rs` `STAGES` table | **Owned** by `cargo xtask build <stage>`; shell scripts kept for byte comparison. |
| `scripts/package-{probe,stage1,stage2-cp2..4}-aarch64.sh` (123 LOC) | `package.rs` `PACKAGES` table | **Owned** by `cargo xtask package <stage>`; shell scripts kept. |
| `scripts/test-homeserver-*.py` (1,588) and start/stop `.sh` (348) | 11 homeserver modules (3,448 LOC) exposed under `cargo xtask homeserver <subcommand>` | **Partially owned / duplicated:** Rust subcommands exist, but `start.rs` still spawns `scripts/test-homeserver-prepare.py` (line 258), `test-homeserver-tls-proxy.py` (405), `register.py` (418), `check.py` (432), `stop.sh` (142), and inline `python3` for OpenSSL/HTTP readiness (`PYCHK`, `PY_READY`) and `python3 -m venv` install mode. CI `stage3-e2e.yml` still calls `test-homeserver-start.sh`, `test-homeserver-test-config.py`, `test-homeserver-stop.sh`; `tools/run_stage3_e2e.py` imports `prepare.py` and spawns `tls-proxy.py` for the untrusted-CA proxy. |
| `scripts/build-stage3-e2e-aarch64.sh`, `build-stage3-live-ipc-aarch64.sh`, `package-stage3-e2e-aarch64.sh`, `package-stage3-live-ipc-aarch64.sh` (240 LOC) | None (no `stage3-e2e` / `live-ipc` in `STAGES`/`PACKAGES`) | **Not in xtask.** Used by stage3 CI and by `run_stage3_e2e.py` / `run_live_ipc_e2e.py` auto-build. |
| `tools/run_stage3_e2e.py`, `tools/run_live_ipc_e2e.py`, `tools/e2e/guest.py` (2,089) | None (runner test explicitly asserts `!is_command("stage3")`) | **Not in xtask.** Stage 3 E2E P1..P7 and live-IPC L1..L5 runner/orchestration. |
| `tools/check_core_offline.sh` (180), `check_public_hygiene.sh` (101), `scan_secrets.sh` (36) | None | Shell/CI only. |
| `tools/stage3_3c_ui_emulator.sh` (744), `stage3_3e05_memory_pressure.sh` (685), `run_stage3_hil.py` (147) | None | Manual evidence/stub harnesses. |
| `scripts/ci/*` (469) | None | Reproducible Stage 1 build wrapper (Dockerfile/local). |
| VioletOS build/test Python | Invoked externally by `package.rs` (`make qemu-image`), `runner.rs` (`python3` + `tools/run.py`) | **External pinned dependency**; cannot be owned by Indigo without forking/replacing the QEMU harness. |

**Key finding:** the largest avoidable non-Rust surface is not an unported
island — it is a **half-finished port**: ~3,448 LOC of Rust homeserver
implementations coexist with ~1,936 LOC of Python/shell still executed on the
CI path; ~909 LOC of legacy Python runners and ~336 LOC of legacy build/package
shell are already superseded by xtask.

## 3. Scored candidates

Scale (1–5): **Security** and **Maintainability** higher = better;
**Effort** and **Regression risk** higher = worse; **ROE** (return on effort)
higher = better. Scores are net of effort/risk.

| Candidate | Files | LOC | Security | Maintainability | Effort | Risk | ROE | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Test homeserver Python + start/stop shell (finish existing xtask ports) | 10 | 1,936 | 3 | 5 | 2 | 3 | 5 | **PORT NOW** |
| `tools/check_core_offline.sh` security guard → xtask | 1 | 180 | 4 | 4 | 2 | 1 | 4 | **PORT NOW** |
| Stage 3 E2E/live-IPC build+package shell → xtask build/package tables | 4 | 240 | 2 | 4 | 2 | 3 | 4 | **PORT NOW** |
| Retire legacy root runners + legacy build/package shell already in xtask | 17 | 1,245 | 1 | 4 | 1 | 1 | 5 | **PORT NOW** (delete/docs; no rewrite) |
| Stage 3 E2E + live-IPC Python runners + `guest.py` → `cargo xtask stage3` / `live-ipc` | 3 | 2,089 | 2 | 4 | 5 | 4 | 2 | **PORT LATER** (hybrid first; full QEMU host is high risk) |
| `tools/check_public_hygiene.sh` + pre-commit | 2 | 104 | 3 | 2 | 3 | 2 | 2 | **LEAVE AS-IS** (thin git/file/strings glue) |
| `tools/scan_secrets.sh` | 1 | 36 | 1 | 1 | 1 | 1 | 1 | **LEAVE AS-IS** (wrapper around pinned gitleaks) |
| Stage 3C / 3E-05 emulator evidence shell harnesses | 2 | 1,429 | 1 | 2 | 5 | 3 | 1 | **LEAVE AS-IS** |
| `tools/run_stage3_hil.py` stub | 1 | 147 | 1 | 2 | 1 | 1 | 1 | **LEAVE AS-IS** |
| `scripts/ci/*` reproducible-build wrapper | 4 | 469 | 3 | 2 | 4 | 4 | 1 | **LEAVE AS-IS** |
| Workflows, Dockerfile, patches, manifests, config | 30 | 1,055 | 2 | 1 | 5 | 4 | 1 | **LEAVE AS-IS** (except command updates when entries move to xtask) |
| Vendor SQL migrations | 59 | 965 | 1 | 1 | 5 | 4 | 1 | **LEAVE AS-IS** |
| VioletOS host-test harness (`run_unit_tests.py`, `integration/run.sh`) | 2 | 1,972 | 2 | 3 | 5 | 4 | 1 | **LEAVE AS-IS** (upstream only; integration logic already Rust) |
| VioletOS QEMU harness Python (`tools/run.py`, `home_grid.py`, `net_relay.py`, etc.) | 5 | 2,386 | 2 | 3 | 5 | 5 | 1 | **LEAVE AS-IS** (upstream; Indigo must not replace QEMU invocation) |
| VioletOS build/package/signing Python (`image/packages/*`, `build_initfs.py`, kernel build scripts) | 13 | 5,105 | 4 | 3 | 5 | 4 | 2 | **PORT LATER** (upstream VioletOS only, not Indigo) |
| VioletOS C/assembly (kernel glue, boot, supervisor, handset drivers, emulator) | 215 | 69,534 | 5 | 3 | 5 | 5 | 1 | **LEAVE AS-IS** / not recommended now |
| Other VioletOS Python/JS (companion, benchmarks, cap_verify, shield-trainer, UI eval, etc.) | ~389 | ~99,500 + 8,375 JS | 2 | 1 | 5 | 3 | 1 | **LEAVE AS-IS** (outside Indigo scope) |

## 4. Specific guidance

### 4.1 `run_stage3_e2e.py` + `run_live_ipc_e2e.py` + `e2e/guest.py`

**Verdict: PORT LATER.** They *can* become `cargo xtask stage3` and
`cargo xtask live-ipc`, but a full rewrite now has high effort and regression
risk against the proven P1..P7 and L1..L5 journeys for modest net return.

What the existing 2,089 LOC do and where it would split:

- **Could move to Rust (host-side orchestration, ~1.5k LOC):**
  - CLI/options, image resolution, `--no-build`, auto-build/package dispatch.
  - CPIO newc parsing and image validation (`guest.cpio_file_size`,
    `run_live_ipc_e2e.validate_live_image` parsing `apps/.manifests` grants,
    `caps:` empty rule, required apps). `xtask/src/runner.rs` already has CPIO
    parsing helpers and unit tests; this is the clearest reuse target.
  - Marker waits and timeouts: `guest.Session.until` polls every 50 ms with
    per-step caps (30 s state markers, 60 s edit frame, 90/120/180 s boot and
    protocol markers); substring/regex predicates over the 4 KiB guest log
    ring, `frame phase=...`, `frame_hash`, draft/cursor checks, JSON/Markdown
    evidence assembly, secret/canary log scans (`scan_boot_log`, live
    `REQUIRED_MARKERS`, `LOG_SCAN_NEEDLES`), screenshot PNG encoding, stale
    screenshot cleanup, and summary/exit-code rules. These become typed
    `Wait`/marker tables and `#[cfg(test)]` tests with synthetic logs —
    directly addressing the class of P4 harness race from PR #19.
  - Test-homeserver state checks (`ensure_test_homeserver`) and untrusted-CA
    proxy orchestration; the latter should call xtask's Rust `tls-proxy` /
    cert-generation modules rather than `importlib`-loading
    `scripts/test-homeserver-prepare.py` and spawning `tls-proxy.py` (today
    lines ~145–175 of `run_stage3_e2e.py`).
- **Must stay (or be adopted only with a much larger project):**
  - QEMU invocation, guest RAM/disk layout, serial touch forwarding, net
    relay (`VIOLET_NET_HOSTS`), reboot/power-cut fixture, and viewer script
    packaging. These live in VioletOS's pinned Python harness (`tools/run.py`
    413, `targets/qemu/home_grid.py` 228, `tools/net_relay.py` 571,
    `tools/qemu_power.py` 37) and in the generated viewer scripts (602 lines
    embedded in the three Indigo Python files; `guest.py` maps guest.ram log
    ring `0x49220000`, scanout `0x79450000`, fixture page `0x49002000`).
  - Image build/packaging (`make qemu-image` in VioletOS) and the fixture
    manifests (`stage3-apps/`, `stage3-live-apps/`, `stage1-apps/`).
  - Guest images and fixtures; no assertion may be weakened when porting.
- **Why not now:** `xtask`'s own runner model still executes a generated
  Python viewer through `python3 harness_shim.py` → VioletOS `run.py`. A
  Rust `xtask stage3` that owns waits/assertions but still uses that Python
  viewer is feasible as a **hybrid first step** (host assertions/evidence in
  Rust, viewer/QEMU untouched), but it leaves Python in the loop and requires
  re-proving every marker/timeout. A full Rust host controller would have to
  reimplement VioletOS QEMU invocation/staging or coordinate an upstream
  Rust harness — high effort, high risk to the journeys that CI has just
  stabilized. Defer until there is a second consumer or a concrete harness
  bug class Rust clearly prevents; then migrate in slices with golden
  evidence comparisons and full Stage 3 + live-IPC runs.

### 4.2 `check_*` and `scan_secrets` shell scripts

- **`tools/check_core_offline.sh` (180 LOC): PORT NOW.** This is not trivial
  glue: it enforces the central isolation invariant (no network deps/features
  in `indigo-core`, no socket patterns in library/binaries, exactly five
  pinned denial-probe blocks with exact start/end/import anchor lines). Today
  that depends on `sed`/`awk`/`grep` parsing of `cargo tree` and source text;
  porting to an xtask check module makes the dependency grammar and the five
  allowed probe ranges typed, unit-testable (positive/negative synthetic
  fixtures: extra probe, missing import, forbidden crate, tokio `net`
  feature), and portable across BSD/GNU tools. Effort is low (180 LOC; no new
  dependency needed) and it cannot affect P1..P7/L1..L5.
- **`tools/check_public_hygiene.sh` (101 LOC) + `.githooks/pre-commit`
  (3 LOC): LEAVE AS-IS.** It is thin glue around `git grep`, `git ls-files`,
  `file` and `strings`, with three modes (`staged`/`tree`/`range`). Rust would
  need to reproduce git ignore/index semantics and binary detection for
  little memory-safety or secret-parsing benefit. Revisit only if the rule
  set grows substantially or shell portability causes observed failures.
- **`tools/scan_secrets.sh` (36 LOC): LEAVE AS-IS.** It is a Docker wrapper
  around pinned `ghcr.io/gitleaks/gitleaks:v8.28.0`; porting would mean
  rewriting or wrapping a dedicated scanner (and CI invokes gitleaks directly).
  No return.

### 4.3 VioletOS harness Python (`make test-unit`, integration entropy/ipc)

**Verdict: LEAVE AS-IS for Indigo.** VioletOS is a pinned external checkout
(`violetos-pin.txt`); Indigo `xtask` cannot own its Makefile or Python without
forking/vendoring the tree and breaking the pin/CI checkout model.

- `make test-unit` is `$(PYTHON) tools/run_unit_tests.py` (1,905 LOC): a
  parallel 32-core test DAG + compile CAS that runs every host test (Rust,
  Python, Swift, Cargo) plus AArch64 cross-compiles. It is orchestration only,
  not a privilege/secret boundary; porting it upstream to Rust is plausible
  later but has high effort and no Indigo-side payoff.
- `tests/integration/run.sh entropy|ipc` (67 LOC shell): the actual entropy
  and IPC scenarios are **already Rust** (`tests/integration/*.rs`, 55 files,
  23,731 LOC; 4 C helpers, 327 LOC). `run.sh` only calls
  `run_unit_tests.py --integration-prep`, compiles two Rust test binaries
  (4 KiB and 64 KiB pages) with `rustc`, and runs them. There is almost no
  non-Rust logic left worth moving; replacing `run_unit_tests.py` orchestration
  with xtask would require owning VioletOS files anyway.
- The guest images stay exactly as they are; Indigo's CI invokes the pinned
  VioletOS commands (`make test-unit`, `tests/integration/run.sh entropy`,
  `... ipc`, `make qemu-image`, `make test-system`). That is thin CI glue and
  should stay.

### 4.4 VioletOS kernel / driver C and assembly

**Verdict: LEAVE AS-IS / NOT RECOMMENDED NOW** unless a concrete
memory-safety payoff is identified and funded; a wholesale Rust port is a
multi-year, deep rewrite far outside an Indigo PR.

Measured at the pin: **69,534 C/assembly LOC in 215 files**, while VioletOS
already has 382,081 Rust LOC. Rough split:

- ~50,135 LOC in handset board targets (Moto G Play 2024: WLAN/QMI/modem/IPA
  ~22,801, loader/fastrpc ~10,429, plus other board code; Moto G Pure `ip/`
  ~7,156 and board code), of which ~15,076 lines are test/probe files.
- ~17,465 LOC in common boot/runtime/supervisor/platform/kernel glue
  (`system/supervisor` 7,124 incl. 1,239 test lines; `boot/loader` 1,607;
  `platform/sel4` 1,455; `kernel/sel4` tracked glue 1,008; `runtime` C 524;
  `services` 1,564; `apps` shims 1,065; etc.).
- Upstream seL4 17.0.0 kernel C/asm itself is **not** tracked here (downloaded
  by `kernel/sel4/build.py` and patched under a delta manifest); porting seL4
  is a separate upstream research project, not an Indigo task.

Security payoff is concentrated in boot verified loader, supervisor/timekeeper/
suspend glue, and handset WLAN/QMI/USB/DMA drivers that parse device/firmware
data; but these run on bare metal without a standard Rust allocator/OS, mixing
assembly, linker scripts, MMIO, SMC and board-specific firmware contracts.
Effort is high (5/5), regression risk is high (5/5), test coverage depends on
QEMU (not exact hardware) and handsets, and Indigo does not own the code.
Recommendation: leave C/asm as-is; if VioletOS upstream wants memory-safety
gains, migrate only new/changed parsers or drivers incrementally with host
model tests (the pattern VioletOS already uses for Rust services), not a
big-bang kernel/driver rewrite.

### 4.5 Other Indigo harnesses

- **Stage 3C/3E-05 shell harnesses (1,429 LOC): LEAVE AS-IS.** Manual
  evidence generators embedding 574 lines of Python viewer and 303 lines of
  scratch Rust probe; they rewrite tracked evidence markdown and are not on
  CI. Port effort is high for negligible security gain; revisit only when
  those gates are actively reworked.
- **`run_stage3_hil.py` (147 LOC): LEAVE AS-IS.** A safe SKIP/checklist stub;
  no privileged or secret work.
- **`scripts/ci/*` (469 LOC): LEAVE AS-IS.** Reproducible-build wrapper and
  container entry are tightly coupled to exact compiler/path-remap/sysroot
  hashes and `SOURCE_DATE_EPOCH`; rewriting them in Rust would risk the
  bit-reproducibility evidence without removing a parsing/memory-safety risk.
- **Workflows/Dockerfile/patches/manifests/config: LEAVE AS-IS**, updating
  only the commands that move to xtask in the planned PRs.

## 5. Recommended sequence (PORT NOW only)

Each item is a single future PR against `main`; none rewrites proven journey
assertions, and all keep P1..P7 and L1..L5 green.

### PR 1 — Finish the xtask homeserver consolidation (retire Python/shell)

- **Scope:** make `cargo xtask homeserver` self-contained: `start.rs` calls
  its own Rust `prepare`, `tlsproxy`, `register`, `check`, `homeserver::stop`
  modules instead of `scripts/test-homeserver-*.py`/`.sh`; replace inline
  `PYCHK`/`PY_READY` readiness/OpenSSL probes with Rust; provide an xtask
  command/helper for the Stage 3 untrusted-CA state/proxy; switch
  `.github/workflows/stage3-e2e.yml` and README/runbooks from
  `test-homeserver-start.sh`, `test-homeserver-test-config.py`,
  `test-homeserver-stop.sh` to `cargo xtask homeserver start|test-config|stop`;
  update the one Python import/spawn in `tools/run_stage3_e2e.py`; delete the
  8 `scripts/test-homeserver-*.py` (1,588 LOC) and 2 start/stop shell scripts
  (348 LOC).
- **Files touched:** `xtask/src/{start,prepare,tlsproxy,register,check,homeserver,main}.rs`,
  `.github/workflows/stage3-e2e.yml`, `tools/run_stage3_e2e.py`,
  `scripts/test-homeserver-*`, `README.md`, `docs/test-homeserver-*.md`.
- **Expected LOC delta:** −1,936 non-Rust; +~150–250 Rust (wiring + tests),
  net ≈ −1,700. Eliminates the duplicated 3,448-LOC Rust/python split and the
  dynamic-import TLS proxy path.
- **Test strategy:** existing `cargo test -p xtask` plus new unit tests
  (arg parsing, 0600/0700 state permissions, secret generation/redaction,
  cert SAN/backdating, stop `--purge` path guard, TLS proxy loopback only,
  `test-config` injection); local Synapse/Docker start→check→probe→test-config→stop
  runbook; full `.github/workflows/stage3-e2e.yml` (Stage 3 P1..P7 including
  **P3 untrusted CA code 76** + live-IPC L1..L5). Before deleting scripts,
  compare secrets-mode/file layout and JSON evidence with the shell path.
- **Journey risk flag: MEDIUM — higher-risk item.** It touches Stage 3 CI
  setup and the untrusted-CA proxy used by P3; it does not change guest
  manifests/images or journey assertions. Keep changes command/plumbing-only
  and verify both CI journeys on the same PR. (If conservative, split into
  “add xtask entries + switch CI” then “delete scripts”, but the target end
  state is one Rust homeserver path.)

### PR 2 — Port `tools/check_core_offline.sh` to `cargo xtask check-core-offline`

- **Scope:** implement the dependency-tree checks (forbidden crate names,
  tokio `net` feature) and source scan (library/binaries, exact five pinned
  denial-probe ranges) in Rust with clear diagnostics; keep
  `tools/check_core_offline.sh` as a 2-line `exec cargo xtask …` wrapper (or
  update CI/docs to call xtask directly) so existing commands keep working.
- **Files touched:** `xtask/src/` (new `offline.rs` + `main.rs`, tests),
  `tools/check_core_offline.sh` (wrapper or deletion), CI workflow/docs
  references.
- **Expected LOC delta:** −180 shell/awk; +~220 Rust + ~150 tests; net small
  increase in LOC but replaces fragile awk with tested, typed logic.
- **Test strategy:** unit tests with synthetic Cargo tree/source fixtures:
  all five probes allowed, a sixth/partial probe fails, allowed imports only,
  forbidden dependency/feature fails, malformed pin anchors fail; run against
  current repo and CI `cargo test`/clippy. No P1..P7/L1..L5 impact.
- **Journey risk flag: LOW** (isolated security guard).

### PR 3 — Add Stage 3 E2E + live-IPC build/package to xtask, retire shell

- **Scope:** add `stage3-e2e` and `stage3-live-ipc` to `xtask` `STAGES` and
  `PACKAGES` (exact RUSTFLAGS/clang/musl/sysroot recipe, relro seal, feature
  flags, test-config/CA/manifest injection with 0600, Home test-patch check,
  `make qemu-image` in VioletOS); switch `.github/workflows/stage3-e2e.yml`,
  the auto-build paths in `run_stage3_e2e.py`/`run_live_ipc_e2e.py`, and
  README to `cargo xtask build/package`; delete the four shell scripts (240
  LOC) after parity verification.
- **Files touched:** `xtask/src/{main,package}.rs`, `tools/run_stage3_e2e.py`,
  `tools/run_live_ipc_e2e.py`, `.github/workflows/stage3-e2e.yml`,
  `README.md`, `scripts/build-stage3-*.sh`, `scripts/package-stage3-*.sh`.
- **Expected LOC delta:** −240 shell; +~120–180 Rust; net ≈ −60 to −120.
- **Test strategy:** xtask unit tests for stage/package selection and env
  table; build via old shell and new xtask and compare resulting image inputs
  (apps bytes, `apps/.manifests`, `test-config.json` mode/content, CA cert,
  patch state) and `initfs.cpio` listing; then full Stage 3 E2E P1..P7 and
  live-IPC L1..L5 in CI. Keep fixture manifests (`stage1-apps`,
  `stage3-apps`, `stage3-live-apps`) unchanged.
- **Journey risk flag: MEDIUM — higher-risk item.** Builds/packages the images
  used by both journeys; flags/flags ordering or injected files drifting would
  break P1..P7/L1..L5. Verify image contents/parity before deleting the shell
  scripts; no journey assertion changes.

### PR 4 — Retire superseded legacy root runners and old build/package shell

- **Scope:** remove the already-ported duplicates: `run_probe.py`,
  `run_stage1.py`, `run_stage2_cp1..4.py` (6 files, 909 LOC) and the legacy
  `scripts/build-{probe,stage1,stage2-cp1..4}-aarch64.sh` +
  `scripts/package-{probe,stage1,stage2-cp2..4}-aarch64.sh` (11 files,
  336 LOC); point README, `CONTRIBUTING`/runbooks and comments to
  `cargo xtask build <stage>`, `cargo xtask package <stage>`,
  `cargo xtask probe|stage1|stage2-cp1..cp4`. No new Rust logic.
- **Files touched:** deleted root Python/shell files; `README.md`,
  `docs/*.md`; comments in `xtask` if needed.
- **Expected LOC delta:** −1,245 non-Rust; ~0 Rust (docs only).
- **Test strategy:** `cargo test -p xtask` (12 tests incl. embedded scripts,
  CPIO, paths); before deletion run one smoke parity check of xtask
  build/package/stage commands against the old scripts; verify no CI workflow
  or script references remain (`grep`). No changes to guest images or
  P1..P7/L1..L5.
- **Journey risk flag: LOW** (no CI or journey path; documentation-dependent).

## Verdict: “maximum Rust without losing returns”

The highest-return Rust boundary is **not** a rewrite of the Stage 3/live-IPC
journeys, not the thin CI/secret/hygiene shell wrappers, and certainly not
VioletOS's 69.5k-line C/assembly boot/driver/kernel layer: those are either
orchestration already exercised by CI, glue around proven tools, or an upstream
multi-year bare-metal project with poor test leverage. The return-maximizing
move is to **finish the migration that already exists and remove its
duplicates**: wire the 3,448-LOC xtask homeserver port to its own modules and
retire the 1,936 LOC Python/shell homeserver path (the only non-Rust surface
that touches secrets, private keys, TLS parsing and CI setup), port the 180-LOC
`check_core_offline` security guard into tested Rust, fold the 240-LOC active
Stage 3 build/package shell into xtask's existing build/package tables, and
delete the ~1,245 LOC of legacy runners/build scripts already superseded by
xtask. That removes roughly 3,600 lines of duplicate non-Rust code, leaves one
toolchain and one tested path for secrets/TLS/build packaging, and keeps every
proven P1..P7 and L1..L5 journey untouched; beyond that, Rust should grow only
where a concrete risk or maintenance pain justifies it (e.g. upstream VioletOS
signing/build tooling or a future hybrid `xtask stage3`/`live-ipc` after the
journey harness has a second consumer).

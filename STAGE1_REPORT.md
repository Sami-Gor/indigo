# Stage 1 report — Indigo isolated core/net boundaries (QEMU only)

Date: 2026-12-22

Note: pin references in this report reflect the state at time of writing.

> **Historical snapshot (Stage 1 closeout).** Statements below about Stage 2
> describe the state at this date. Stage 2 was subsequently completed through
> CP4 and landed on `main` at `8088c7fa736e2cffb98214be139acda637cef84f` (see `README.md` and
> `STAGE2_DESIGN.md` §12); current suites are indigo-core 69 / indigo-net 33.

## Pins

- Combined VioletOS: `23da419e3160384100f50df33b4c36ab7ba1661a` (`indigo-phase1-combined`, merge of `b9a728a` entropy-trusted-source and `f5e210f` ipc-capability-scoped from `d9f05704`)
- Combined verification: `make test-unit` (350 passed, 0 failed), `tests/integration/run.sh entropy` (9 passed in both page profiles), `tests/integration/run.sh ipc` (7 passed in both page profiles), `make qemu-image && make test-system` (exit 0, including entropy and IPC layers)
- Stage 1 changes are in this Indigo commit; Stage 2 had not started at this Stage 1 closeout (historical; later completed at `main` `8088c7fa736e2cffb98214be139acda637cef84f`)
- Toolchain: `rustc 1.91.1 (ed61e7d7e 2025-11-07)`, AArch64 musl static-PIE, `#![forbid(unsafe_code)]` in both crates and binaries

## Binaries

- `indigo-core`: 365,544 bytes; SHA-256 `61f7d217eaf0e4e52a04ff5c3da73ae834c34e4cbf40e02e847cddda03fa63e3`; ELF64 AArch64 static-PIE, stripped; `elf_check.py` `problems: []`, PIE true
- `indigo-net`: 1,059,104 bytes; SHA-256 `7871ab50f78dc307ea0afea7300eeb48ae1a6740e994655890c6b596713a0579`; ELF64 AArch64 static-PIE, stripped; `elf_check.py` `problems: []`, PIE true

## Commands

```sh
cd $HOME/violetos-indigo-base
git rev-parse HEAD
make test-unit
tests/integration/run.sh entropy
tests/integration/run.sh ipc
make qemu-image && make test-system

cd $HOME/indigo
cargo test --offline --lib
rustc --version
VIOLETOS_DIR=$HOME/violetos-indigo-base ./scripts/build-stage1-aarch64.sh
VIOLETOS_DIR=$HOME/violetos-indigo-base ./scripts/package-stage1-aarch64.sh
VIOLETOS_DIR=$HOME/violetos-indigo-base VIOLET_EMULATOR_ACCEL=tcg ./run_stage1.py
```

## Guest evidence (AArch64 QEMU)

```text
[open] entropy: ready source=virtio-rng bytes=64 health=ok
indigo-net: stage=start arch=aarch64 capability_net=present ipc_listen=/dev/violet/ipc/listen/indigo-net
indigo-net: egress_guard_selftest blocked=14 loopback=blocked private=blocked linklocal=blocked public_allowed=true standin_allowed=true
indigo-net: egress_blocked target=127.0.0.1 resolved=127.0.0.1 reason=loopback connect_attempted=false
indigo-net: egress_blocked target=10.0.0.1 resolved=10.0.0.1 reason=private connect_attempted=false
indigo-net: egress_blocked target=169.254.169.254 resolved=169.254.169.254 reason=link-local connect_attempted=false
indigo-net: egress_blocked target=localhost resolved=127.0.0.1 reason=loopback connect_attempted=false
indigo-net: listening path=/dev/violet/ipc/listen/indigo-net service=indigo-net
indigo-core: stage=start arch=aarch64 capability_net=absent
indigo-core: framing_bounds max_request=1024 max_response_body=65536
[open] policy: indigo-core (pid 116) may not use net
indigo-core: network_denied=true tcp_errno=13 udp_errno=13 expected=EACCES
indigo-core: ipc_connected=true path=/dev/violet/ipc/connect/indigo-net peer=indigo-net cap_net=false
indigo-core: ipc_request path=/_matrix/client/versions host=matrix.org frame_bytes=44 bounded=true
indigo-net: peer=indigo-core identity=ok
indigo-net: ipc_request path=/_matrix/client/versions host=matrix.org frame_bytes=44 bounded=true
indigo-net: proxy status=200 path=/_matrix/client/versions host=matrix.org body_bytes=1627 tls=TLSv1.3 peer=198.18.0.5:443 egress_check=passed
indigo-net: done exit=0
indigo-core: ipc_response status=200 path=/_matrix/client/versions body_bytes=1627 has_versions=true zeroized=true
indigo-core: done exit=0
[open] indigo-net (pid 115) exited with status 0 (3 ms to end)
[open] indigo-core (pid 116) exited with status 0 (0 ms to end)
```

## Residual limits

- Open Runtime remains the enforcement point and policy input provider; a compromised Open Runtime can skip or lie about policy. Supervisor-minted per-pair seL4 endpoints are not adopted.
- Fogona/Moto G Play 2024 handset gate remains open (missing shared factory firmware cache; real cold-boot readiness/fail-closed checks unverified on hardware).
- At this Stage 1 closeout, Stage 2 (auth, persistent E2EE keys, SQLite) had not started (historical; Stage 2 completed through CP4 at `main` `8088c7fa736e2cffb98214be139acda637cef84f`).

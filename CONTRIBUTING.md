# Contributing to Indigo

Thanks for your interest in Indigo. This guide covers what you need to build,
test, and submit a change.

## Prerequisites

- **Rust toolchain**: pinned in [`rust-toolchain.toml`](rust-toolchain.toml)
  (channel `1.98.1`, with the `aarch64-unknown-linux-musl` and
  `aarch64-unknown-none` targets, `minimal` profile). With `rustup`, the pin
  is picked up automatically when you work in the repository.
- **VioletOS checkout** (for QEMU / integration work only): a VioletOS tree at
  the pinned commit (see [`violetos-pin.txt`](violetos-pin.txt)); set
  `VIOLETOS_DIR=/path/to/violetos` as described in the [README](README.md).
  Host-only unit tests do not need VioletOS.

## Local checks before opening a PR

Run these from the repository root:

```sh
cargo build --locked --workspace
cargo test --locked -p indigo-core
cargo test --locked -p indigo-net
cargo clippy --locked -p indigo-core --all-targets -- -D warnings
cargo clippy --locked -p indigo-net  --all-targets -- -D warnings
bash tools/check_public_hygiene.sh tree
```

CI additionally runs `cargo test --workspace --locked` and the ARM64 QEMU stage
suites; see [docs/ci-reproducibility.md](docs/ci-reproducibility.md) for how
those are reproduced locally.

You can optionally enable the tracked `pre-commit` hook, which runs the public
hygiene check in `staged` mode:

```sh
git config core.hooksPath .githooks
```

## Repository invariants

Please keep these in mind when preparing a change:

- **`protocol.rs` copies must stay byte-identical.**
  `indigo-core/src/protocol.rs` and `indigo-net/src/protocol.rs` are two
  copies of the same IPC implementation, and CI enforces byte equality with
  `cmp`. If you change the wire protocol, update both copies in the same
  commit and bump `PROTOCOL_VERSION` for incompatible wire changes.
- **`indigo-core` must remain offline.** It runs without `Cap::Net` and must
  have no network dependencies or socket usage beyond the fail-closed denial
  probes in `indigo-core/src/bin/indigo-core.rs`. Network I/O belongs in
  `indigo-net`.
- **Licence: Apache-2.0.** Contributions are submitted under the Apache
  License, Version 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Reporting security issues

Do **not** open a public issue for suspected vulnerabilities. Follow
[SECURITY.md](SECURITY.md) and report privately through GitHub Security
Advisories.

## Pull requests

Use the pull request template and describe the change, the checks you ran, and
any protocol or isolation implications.

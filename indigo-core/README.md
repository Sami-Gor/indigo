# indigo-core

Capability-isolated, end-to-end-encrypted Matrix crypto core for Indigo on VioletOS.

`indigo-core` is the security-sensitive half of Indigo. It wraps the Matrix
crypto machine (Olm/Megolm identity and device state), maintains the encrypted
SQLite crypto store and sealed session record under `/data/indigo-core`,
implements bounded protocol v3 IPC framing/reassembly and role policy, an
encrypted capped outbound queue, bounded sync parsing, explicit-only SAS
verification, device trust, single-instance guard handling, and the bounded
`ViewModel` publisher/typed command handler for live UI IPC. It is designed to
run **without `Cap::Net`**: all network access is isolated in `indigo-net` over
bounded IPC.

> **Pre-1.0 alpha source preview.** This crate is intended for security review
> and testing, not production use. APIs may change, and full handset/hardware
> validation is still open (see
> [issue #6](https://github.com/Sami-Gor/indigo/issues/6)).

## Installation

```toml
[dependencies]
indigo-core = "0.1.0-alpha.3"
```

## Minimal usage

```rust
fn main() -> Result<(), &'static str> {
    let txn_id = indigo_core::idempotency::new_txn_id()?;
    assert!(indigo_core::idempotency::is_valid_txn_id(&txn_id));
    Ok(())
}
```

## Features

Default features are empty. The `stage1-proof`, `cp1-proof`, `cp3-proof`,
`cp4-proof`, `test-homeserver`, `e2e-proof`, and `live-ui-proof` features select
QEMU-only proof and end-to-end test paths; they are off by default and never
enabled in release builds.

## Links

- Repository: <https://github.com/Sami-Gor/indigo>
- Threat model: <https://github.com/Sami-Gor/indigo/blob/main/THREAT_MODEL.md>
- Security policy: <https://github.com/Sami-Gor/indigo/blob/main/SECURITY.md>

## License

Apache-2.0. See the repository's [LICENSE](https://github.com/Sami-Gor/indigo/blob/main/LICENSE)
file for details.

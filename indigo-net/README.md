# indigo-net

Capability-scoped, network-only Matrix worker with strict DNS, HTTP, TLS, and egress validation for Indigo on VioletOS.

`indigo-net` is the only Indigo component that holds `Cap::Net`. It terminates
TLS 1.3 with rustls, validates DNS answers before connecting and pins the
resolved address, blocks non-public destinations (loopback, private,
link-local, metadata, and other reserved ranges) with an egress guard, refuses
HTTP redirects, enforces strict HTTP/1.0–1.1 and chunked-body parsing with
bounds, and implements protocol v3 IPC framing/reassembly with explicit peer
and proxy-path allow-lists. It contains no Matrix crypto state, UI, or
persistent identity keys; the crypto core remains in `indigo-core`.

> **Pre-1.0 alpha source preview.** This crate is intended for security review
> and testing, not production use. APIs may change, and full handset/hardware
> validation is still open (see
> [issue #6](https://github.com/Sami-Gor/indigo/issues/6)).

## Installation

```toml
[dependencies]
indigo-net = "0.1.0-alpha.3"
```

## Minimal usage

```rust
use std::net::IpAddr;

fn main() {
    let loopback: IpAddr = "127.0.0.1".parse().expect("valid IP address");
    assert!(indigo_net::egress::block_reason(loopback).is_some());
}
```

## Features

Default features are empty and block the VioletOS runtime-resolver stand-in
range `198.18.0.0/15`. The `stage1-proof`, `cp1-proof`, `cp3-proof`,
`cp4-proof`, `test-homeserver`, `e2e-proof`, and `violetos-standin` features
select QEMU-only proof/test paths; they are off by default and never enabled in
release builds.

## Links

- Repository: <https://github.com/Sami-Gor/indigo>
- Threat model: <https://github.com/Sami-Gor/indigo/blob/main/THREAT_MODEL.md>
- Security policy: <https://github.com/Sami-Gor/indigo/blob/main/SECURITY.md>

## License

Apache-2.0. See the repository's [LICENSE](https://github.com/Sami-Gor/indigo/blob/main/LICENSE)
file for details.

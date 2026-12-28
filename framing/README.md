# indigo-framing

[![crates.io](https://img.shields.io/badge/crates.io-0.1.0--alpha.4-blue)](https://crates.io/crates/indigo-framing/0.1.0-alpha.4)
[![docs.rs](https://docs.rs/indigo-framing/0.1.0-alpha.4/badge.svg)](https://docs.rs/indigo-framing/0.1.0-alpha.4)

Bounded length-prefixed request/response framing for IPC and HTTP-style payloads.

`indigo-framing` is a small, dependency-free (standard-library-only) codec for
length-prefixed frames and bounded HTTP-style request/response payloads. Every
outer frame uses a 4-byte big-endian length prefix and is validated against a
caller-provided maximum before allocation; request paths/hosts and response
bodies have strict caps and fail closed on malformed input. The crate forbids
`unsafe`.

## Usage

```rust
use indigo_framing::{read_frame, write_frame, MAX_REQUEST_FRAME};
let mut wire = Vec::new();
write_frame(&mut wire, b"hello", MAX_REQUEST_FRAME)?;
let payload = read_frame(&mut std::io::Cursor::new(wire), MAX_REQUEST_FRAME)?;
assert_eq!(payload, b"hello");
```

## Bounds safety

Lengths are checked before allocating buffers (`try_reserve_exact`), oversized
reads/writes return `FrameError::TooLarge`, and malformed headers, lengths, or
request fields return `FrameError::Malformed`. Outer-frame limits are supplied
by the caller (for example `MAX_REQUEST_FRAME` or `MAX_RESPONSE_FRAME`).

## Status

Pre-1.0 alpha source preview for security review and testing; not
production-ready. APIs may change before 1.0. See the
[Indigo repository](https://github.com/Sami-Gor/indigo) for the wider project,
[SECURITY.md](https://github.com/Sami-Gor/indigo/blob/main/SECURITY.md), and
[THREAT_MODEL.md](https://github.com/Sami-Gor/indigo/blob/main/THREAT_MODEL.md).

## License

Apache-2.0. See the repository's
[LICENSE](https://github.com/Sami-Gor/indigo/blob/main/LICENSE).

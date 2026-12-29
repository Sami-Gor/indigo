# Protocol v3 fuzz targets

Standalone `cargo-fuzz` crate excluded from the workspace (root `Cargo.toml`
`exclude = [..., "fuzz"]`), so stable `cargo test --locked --workspace` and
shipped builds never compile or depend on `libfuzzer-sys`.

## Target: `protocol_decode`

Feeds arbitrary bytes into the protocol v3 decoder in both `indigo-core` and
`indigo-net` (`read_message`, `read_frame`, `FrameHeader::parse`,
`validate_message`):

- **no panic**: any decoder panic fails the fuzzer;
- **no hang**: decoding a finite byte slice is bounded by its length and
  libFuzzer's default timeout;
- **bounded allocation**: a counting global allocator fails the run if one
  decode call allocates more than 2 MiB. Oversized outer lengths are rejected
  before allocation and reassembly is capped by `max_body_len(msg_type)`.

## Run

Requires nightly Rust and `cargo-fuzz`:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz

# smoke run (10,000 inputs)
cargo +nightly fuzz run protocol_decode -- -runs=10000
```

`fuzz/corpus/protocol_decode/` is tracked so each run starts from prior
coverage; new units are written there automatically, so commit them when they
add coverage. `fuzz/artifacts/` and `fuzz/target/` stay ignored.

The deterministic property tests in
`indigo-core/tests/protocol_v3_properties.rs`,
`indigo-core/tests/ui_ipc_properties.rs`, and
`indigo-net/tests/protocol_v3_properties.rs` cover the same decoder and queue
invariants on stable under `cargo test --locked --workspace`.

# Fuzzing status

## protocol_decode

First execution: 2026-12-29, commit 1afb9b6, rustc 1.103.0-nightly,
cargo-fuzz 0.13.2, aarch64-apple-darwin.

| run | corpus at start | duration | executions | edges | features | result |
|---|---|---|---|---|---|---|
| 1 | empty | 300 s | 3,241,472 | 416 | 628 | no crashes |
| 2 | 131 files | 300 s | 3,303,960 | 688 | 972 | no crashes |

Run 2 added 27 corpus units and ended with 148 files tracked in
`fuzz/corpus/protocol_decode/`. Peak RSS 544 MB against a 4096 MB cap; memory
plateaued rather than climbing.

Coverage reached `FrameHeader::parse` in both `indigo-net` and `indigo-core`,
the `Partial` reassembly path, and payload length handling.

## Limits

- Five minutes per run on a single target. A clean run is not proof of safety.
- The crypto-store and IPC decoders have no fuzz target and are not covered.
- Coverage plateaued: 660 of 688 edges came from the seed corpus, and the
  remaining 3.3M executions added 28 edges.

## Reproducing

    cargo +nightly fuzz run protocol_decode -- -max_total_time=300

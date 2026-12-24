## Summary

<!-- What does this change do, and why? Link any related issue. -->

## Checklist

- [ ] Tests pass (`cargo test --locked --workspace`, or the relevant crate)
- [ ] Clippy is clean (`cargo clippy --locked -p indigo-core --all-targets -- -D warnings` and the same for `indigo-net`)
- [ ] If `indigo-core/src/protocol.rs` or `indigo-net/src/protocol.rs` was touched, the two copies are still byte-identical
- [ ] `bash tools/check_public_hygiene.sh tree` passes

# Audit status

Summary of the 82-finding audit triage for Indigo (`main`).

| Classification | Count |
| --- | ---: |
| FIXED | 42 |
| STILL OPEN | 35 |
| ACCEPTED RISK | 5 |
| DEFERRED | 0 |
| **Total** | **82** |

No High or Critical findings are open.

## Changes since the first triage

- **#57 fixed:** indigo-framing host decode now matches encode (PR #42, published as 0.1.0-alpha.4).
- **#38 fixed:** `--all-features` build compiles (PR #44, commit cb37c9f).

## Supported configurations

`cargo check --workspace --all-features` is supported and checked in CI.

`cargo clippy --all-features` is **not** a supported configuration. The proof
features (`stage1-proof`, `cp1-proof`, `e2e-proof`) are mutually exclusive
builds, so enabling them together makes code in the unused build look dead.
CI runs clippy per crate on the default feature set.

## Accepted risks

The five accepted-risk items are documented with rationale and decision triggers in
[THREAT_MODEL.md](../THREAT_MODEL.md#4d-accepted-risks):

- **#39** — internal worktree names in docs and scripts
- **#40** — release tag annotated but unsigned
- **#41** — old pre-rewrite refs still fetchable
- **#63** — host-side store file modes
- **#67** — minimal sync filter ignores `timeline.limited` / `prev_batch`

The full numbered finding list is kept outside the repository and is not copied here.

# Audit status

Summary of the 82-finding audit triage for Indigo (`main`).

| Classification | Count |
| --- | ---: |
| FIXED | 40 |
| STILL OPEN | 37 |
| ACCEPTED RISK | 5 |
| DEFERRED | 0 |
| **Total** | **82** |

No High or Critical findings are open.

## Accepted risks

The five accepted-risk items are documented with rationale and decision triggers in
[THREAT_MODEL.md](../THREAT_MODEL.md#4d-accepted-risks):

- **#39** — internal worktree names in docs and scripts
- **#40** — release tag annotated but unsigned
- **#41** — old pre-rewrite refs still fetchable
- **#63** — host-side store file modes
- **#67** — minimal sync filter ignores `timeline.limited` / `prev_batch`

The full numbered finding list is kept outside the repository and is not copied here.

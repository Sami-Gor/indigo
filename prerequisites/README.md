# VioletOS prerequisites for Indigo (Phase 1 drafts — historical)

Two draft prerequisites derived from the Stage 0 blockers. This directory is
a **historical design record** as of the Stage 0 baseline (Indigo commit
`a6db953d2f7d1d9ac29f45aee787e24ea330fc59`, VioletOS pin
`d9f0570444750935f523c82b4be00dde09140e4e`). Both prerequisites were
subsequently implemented in VioletOS pin `262b9f2a`; Stage 1 and Stage 2 are
complete (Stage 2 through CP4 at `main` `a9e9a5f` — see `README.md`). At the
time of these drafts, no Matrix identity keys were generated and Stage 1 had
not yet begun.

1. [01-trusted-entropy-source.md](01-trusted-entropy-source.md) —
   trusted platform entropy delivered to VioletOS consumers, documented
   boot readiness, and fail-closed behaviour. Acceptance tests cover
   normal/failed host paths, QEMU virtio-rng, and handset sources
   (`ELLIS_RANDOM` / ABL `rng-seed`).
2. [02-capability-scoped-ipc.md](02-capability-scoped-ipc.md) —
   mutually manifest-granted IPC between a network-denied crypto app and
   the net worker without `Cap::Net`, with a positive authorized-channel
   test plus negative tests for network denial, unauthorized peers, and
   descriptor smuggling.

Both documents use the shipped VioletOS source paths at the pin above and
follow the repository rule that fast host integration tests carry the
main assertions while real AArch64 dispatch coverage extends the existing
`make test-system` boots.

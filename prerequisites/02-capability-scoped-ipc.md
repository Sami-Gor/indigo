# VioletOS prerequisite 2: capability-scoped IPC between a network-denied crypto app and the net worker

**Status:** Historical draft prerequisite for Indigo Phase 1 (kept for
design history; implemented in VioletOS pin `262b9f2a`; Stage 1 and Stage 2
are complete at `main` `8088c7fa736e2cffb98214be139acda637cef84f`).
**VioletOS pin inspected:** `d9f0570444750935f523c82b4be00dde09140e4e`.
**Stage 0 baseline preserved:** no Stage 0 probe, image, or result is changed
(Indigo baseline: pre-rewrite commit, no longer available). At the time of this draft, no Matrix identity keys were generated
and Stage 1 had not yet begun.

## 1. Why this prerequisite exists

Indigo's planned Stage 1 boundary puts long-term keys in a `crypto-core`
app with **zero network capability** (`indigo-core`) and TLS/Sliding Sync in
a separate `net-worker` app (`indigo-net`). That boundary is only meaningful
if:

1. the crypto app cannot obtain network access, even indirectly, and
2. the two apps have a capability-scoped channel that does not require the
   crypto app to hold `Cap::Net`.

The current VioletOS pin lacks such a channel.

### Current VioletOS constraints (source references)

- **Socket creation requires `Cap::Net`.** AArch64 syscall 198 →
  AArch32 281 is checked at `runtime/open/syscall.rs:1293-1300`:
  `a[0] != 1 && !self.may(i, Cap::Net)` returns `EACCES` (or waits for
  consent on an installed app). `AF_INET`/`AF_INET6` are the only domains
  `socket()` accepts (`runtime/open/sockets.rs:274-286`). The check is per
  app slot/owner, not per thread: `runtime/open/manifest.rs:85-137` looks
  up the app's profile; `system/sentinel/decide.rs:24-88,167-185` decides
  from that app's manifest.
- **`socketpair` is local to one app/process tree.** `runtime/open/sockets.rs:350-385`
  creates an `AF_UNIX, SOCK_STREAM` pair from `open_pipe()` using
  `loopback::Budget`; `runtime/open/loopback.rs:1-31,38-47,112-125` says
  an app is its owner (forked children share it) and describes bounded
  byte queues. `sendmsg`/`recvmsg` can carry `SCM_RIGHTS` descriptors
  (`runtime/open/cmsg.rs`, `runtime/open/sockets.rs:1061-1125`). There are
  no `AF_UNIX` pathname sockets (`runtime/open/README.md:143`).
- **Cross-app loopback still needs `Cap::Net`.** Loopback reach is
  `same || serves & SERVE_APPS` (`runtime/open/loopback.rs:76-99`),
  exposed by `runtime/open/sockets.rs:120-137`; `serve: apps` is a
  manifest word (`tools/build_initfs.py:703,727-732`) with no user
  consent and one loopback port namespace (`runtime/open/README.md:143`).
  Both sides still open `AF_INET` sockets, so both need `Cap::Net`; a
  network-denied crypto app cannot use it.
- **The Agent channel is a narrow precedent, not a general primitive.**
  `/dev/violet/agent` requires `Cap::Llm`
  (`system/sentinel/decide.rs:190-204`, `system/sentinel/common.rs:61-98`,
  `runtime/open/syscall.rs:1532-1536`), and the runtime creates a
  connection to the fixed `AGENT_PORT` 1000
  (`runtime/open/sockets.rs:671-697`, `runtime/open/loopback.rs:112-125`),
  injecting a caller-name hello (`loopback::agent_hello`). The Agent's
  manifest includes `caps: net` and `serve: apps` (`apps/open/agent/manifest.txt`).
  This shows a runtime-created channel can be capability-gated, but it is
  single-purpose, has no arbitrary peer grants, and relies on the Agent's
  network listener.
- **Manifest policy currently has no peer grant vocabulary.**
  `tools/build_initfs.py:695-748` validates only `caps`, `data`, `tmp`,
  `serve`, `why`; unknown lines fail the build. `Profile` in
  `system/sentinel/decide.rs:24-88` parses `caps`, `data`, `tmp`; `Cap`
  is a fixed bit set (`system/sentinel/common.rs:61-149`). Sentinel
  operations are `OP_ASK`, `OP_PATH`, `OP_DEVICE`, `OP_SYS`, `OP_EXEC`
  (`system/sentinel/engine.rs:98-160`); there is no peer-IPC decision.
- **Enforcement/media caveat.** The Open Runtime is still the enforcement
  point and supplies the Sentinel with its inputs; a compromised Open
  Runtime can skip or lie about a policy question (`system/sentinel/README.md:5,34-40`;
  `runtime/open/README.md:140-143`; also `THREAT_MODEL.md` blocker B).
  This prerequisite closes the **app-level** boundary (unauthorized
  peers and network denial); it does not claim protection against a
  compromised Open Runtime. See §5 for how to make that residual risk
  explicit in the implementation.

## 2. Required capability-scoped IPC contract

This is a new VioletOS primitive (not a Matrix feature). Names below are
normative proposals for the acceptance tests; implementation may adjust
storage/ABI details but MUST satisfy the observable contracts.

### 2.1 Manifest capability (mutual authorization)

Add a new manifest key `ipc:` to the checked manifest format in
`tools/build_initfs.py` (`read_manifest`, `pack_manifests`) and the
Sentinel parser (`system/sentinel/decide.rs` `Profile::parse`):

```text
# crypto-core/manifest.txt  (NO `caps: net`)
ipc: connect net-worker

# net-worker/manifest.txt   (the only app with network access)
caps: net
ipc: accept crypto-core
```

Rules:

- `ipc: connect <peer>` grants an app a **client** channel to `<peer>`
  only if `<peer>`'s manifest has `ipc: accept <this-app>`.
- `ipc: accept <peer>` grants an app a **listener** reachable only by
  `<peer>` (which must itself have `ipc: connect <this-app>`).
- Both directions MUST be present for a channel to exist. A one-sided
  declaration grants nothing.
- `<peer>` MUST be an exact boot-image app name from the image manifest
  table, not self, no wildcards, no `/`, no `.`/`..`, length within the
  existing app-name rules. Build fails on malformed lines, unknown
  peers, self-references, wildcards, or a manifest over the 2 KiB limit.
- Initial prerequisite grants are **boot-image only** (`Origin::Image`):
  `Profile::parse` MUST deny/ignore `ipc:` for `Origin::Installed` and
  `Origin::Other` so an Agent/USB-installed program cannot claim a
  channel by shipping its own manifest. (A later consent-gated installed
  policy can be a separate change.)
- Bound the lists (e.g. <= 4 peers per direction), match existing
  fail-closed behavior for oversized/malformed manifests, and record
  refusals once in the log without leaking app data.

### 2.2 Channel API (testable ABI)

Expose a stream IPC channel without requiring `Cap::Net`. The existing
`/dev/violet/agent` open-as-connected-socket pattern
(`runtime/open/syscall.rs:1532-1536`, `runtime/open/sockets.rs:671-697`)
is the model; generalize it with explicit peer/server roles and mutually
checked manifests:

- **Server listener:** `/dev/violet/ipc/listen/<service>` may be opened
  by the app whose `App::owner == <service>` only when its image manifest
  contains at least one `ipc: accept <peer>`. `open()` returns a listener
  descriptor; `accept`/`accept4` returns connected descriptors.
  `open` by any other app owner or without an `accept` grant returns
  `EACCES`. Opening a second listener for the same service returns
  `EADDRINUSE` (or documented single-listener policy).
- **Client connect:** `/dev/violet/ipc/connect/<service>` may be opened
  by an app whose image manifest has `ipc: connect <service>` **and**
  where `<service>`'s manifest has `ipc: accept <client-owner>`.
  `open()` returns a connected stream descriptor.
  - Missing/one-sided grant, forbidden origin, unknown service, or
    malformed service name: `EACCES` (no existence oracle).
  - Authorized but server not listening: `ECONNREFUSED`.
- **Stream semantics:** `read`, `write`, `readv`, `writev`, `poll`,
  `epoll`, `FIONREAD`/ioctl, `shutdown`, `close`, `dup`, and normal
  descriptor inheritance behave as for the existing loopback pipe
  (`runtime/open/loopback.rs`). The runtime injects the client owner as
  an unforgeable first line on the accepted stream, e.g.
  `violet-ipc 1 crypto-core\n` (same principle as `agent_hello`,
  `loopback.rs:119-125`), before any client bytes; tests can verify it.
- **No network path:** opening/using `/dev/violet/ipc/*` MUST NOT call
  the network bridge (`services/net`), Radio, DNS resolver, socket slot
  allocator, or `AF_INET`/`AF_INET6` code; it MUST succeed with
  `Cap::Net` absent. A crypto app holding no `net` capability must still
  get `EACCES` from `socket(AF_INET, ...)`/`socket(AF_INET6, ...)` and
  cannot connect/send/DNS. No `serve: apps`/`serve: lan` semantics are
  involved and no loopback port is bound.
- **No descriptor smuggling:** `SCM_RIGHTS`/FD passing (`sendmsg`/
  `recvmsg`, `runtime/open/cmsg.rs`, `sockets.rs:1061-1125`) MUST be
  refused with `EOPNOTSUPP` on IPC channel descriptors (both `connect`
  and accepted stream). `memfd_create`/shared-memory mapping is not
  shared across apps by this channel; v1 transports bytes only. This
  prevents the net worker from handing a network socket descriptor to the
  crypto app (and vice versa).
- **Bounds and lifetime:** reuse bounded loopback budgets/quotas (e.g.
  `CAP = 32 KiB` per direction, bounded total/per-app pipes, backlog <= 8;
  `runtime/open/loopback.rs:38-54`) or stricter dedicated limits; never
  allocate unbounded memory. Listener/peer close or app exit yields EOF
  / `EPIPE` / `ECONNRESET` and tears down channels; a stale service or
  reused descriptor is never served under an old owner. Re-check manifest
  grants on every listener/connect open and after app restart.
- **Logging:** log one line per denied open (`ipc: refused connect
  <client> -> <service>: ...`), never payload bytes; no entropy/secrets.

### 2.3 Enforcement points and source mapping

The implementation should mirror existing split boundaries:

| Layer | Change |
| --- | --- |
| Manifest build validation | `tools/build_initfs.py:695-748` `read_manifest`: accept and validate `ipc:` lines; `pack_manifests` already emits them unchanged into `/apps/.manifests`. |
| Sentinel vocabulary/decisions | `system/sentinel/common.rs` add wire op(s) and any peer-grant representation; `system/sentinel/decide.rs` `Profile` add bounded `ipc_connect`/`ipc_accept` lists, parse only for `Origin::Image`, add `ipc_allowed(client_owner, client_profile, server_owner, server_profile)` requiring both directions; `system/sentinel/engine.rs` handle the new request with existing CRC/sequence/field-length fail-closed checks. |
| Runtime policy stub | `runtime/open/policy.rs` adds a fail-closed `ipc_allowed` call (no answer, bad CRC, malformed verdict -> deny), matching existing `ask`/`path_rule` pattern. |
| Runtime manifest/profile | `runtime/open/manifest.rs:85-137` exposes the image/installed profile; `ipc` grants are read from the same image manifest path (`/apps/.manifests`) and never from writable storage. |
| Syscall/device open | `runtime/open/syscall.rs` `open` dispatch (`around 1440-1600`) handles `/dev/violet/ipc/listen/NAME` and `/connect/NAME` before `device_cap` returns `ENOENT`; checks owner/manifest via policy; creates a new `Kind::Ipc` listener/stream in `runtime/open/device.rs` or extends loopback kinds without entering `socket_call` (`syscall.rs:1293-1300`). |
| Stream implementation | Reuse `runtime/open/loopback.rs` `Pipe`/`End`/`Listener` and `Budget`; add a separate `Kind::Ipc` (not `Tcp`) and reject `SCM_RIGHTS` on it; ensure `read/write/poll/epoll/FIONREAD/shutdown` paths handle it. Do not route through `services/net`, Radio, or `slots.rs`. |
| Optional stronger isolation | If VioletOS wants protection from a compromised Open Runtime, mint pair-specific seL4 endpoints/capabilities in the supervisor (`system/supervisor/supervisor.c` grant pattern, cf. `OPEN_SLOT_NET`/`OPEN_SLOT_BT` around lines 2353-2435) after verifying the signed manifest table, and hand only those endpoints to the two apps. That is a separate hardening step; the acceptance tests below cover the app-level boundary first. |

## 3. Acceptance tests

Acceptance requires **both** a positive authorized-channel test and
negative tests for network access and unauthorized peers. All tests use
the shipped parser/policy/runtime sources where possible; QEMU covers the
real syscall dispatch (`runtime/open/syscall.rs` is a stand-in in host
integration tests; see `tests/integration/README.md:57-67`).
Per repository rules, add host integration scenarios under
`tests/integration/scenarios/` and extend the existing
`targets/qemu/test_system.py` boots; do not add a new QEMU suite or
`make test-*` target.

### 3.1 Positive test — authorized channel with zero network capability

Add `tests/integration/scenarios/ipc.rs`:

1. Build a phone:
   ```rust
   let mut w = World::boot(Image::new()
       .app("crypto-core", "ipc: connect net-worker")
       .app("net-worker", "caps: net\nipc: accept crypto-core"));
   let server = w.open_app("net-worker");
   let client = w.open_app("crypto-core");
   ```
   Assert `!w.app(client).holds(Cap::Net)`.
2. Open `/dev/violet/ipc/listen/net-worker` as `net-worker`; open
   `/dev/violet/ipc/connect/net-worker` as `crypto-core`; `accept4` on
   the listener.
3. Assert the accepted stream starts with the injected identity line
   `violet-ipc 1 crypto-core\n` (read it before app payload), then send
   bytes both directions (`crypto-core` → `net-worker` and a reply
   `net-worker` → `crypto-core`); assert exact bytes, `poll`/`epoll`
   readiness, `shutdown`/EOF, and close behavior.
4. Assert the channel works while `crypto-core` has **no** `Cap::Net`
   and no network bridge/Radio activity (e.g. no socket slot/DNS/name
   entry created for its IPC descriptors; check runtime net/name state or
   the fake bridge call log).
5. Assert `net-worker` still has `Cap::Net` (`socket(AF_INET, STREAM)`
   succeeds) and remains the only side able to use `services/net`/Radio.

### 3.2 Negative test — network access stays denied for the crypto app

In the same `ipc.rs` scenario (and/or a dedicated test with the same
image):

1. After the authorized channel is open and used, assert `crypto-core`:
   - `socket(AF_INET, SOCK_STREAM)` and `socket(AF_INET, SOCK_DGRAM)`
     return `EACCES`;
   - `socket(AF_INET6, SOCK_STREAM)` returns `EACCES`;
   - `socket(AF_UNIX, ...)`/pathname IPC remains unavailable (existing
     contract; only `socketpair` inside the app);
   - `/dev/violet/agent`, `/dev/violet/bluetooth`, `/dev/violet/hci` and
     other capability devices remain `EACCES` (no new powers implied);
   - DNS/network bridge remains untouched: no stand-in name is created
     for it and its `net`/slot count is unchanged by the IPC channel.
2. Assert FD smuggling is blocked: an attempt by `net-worker` (or
   `crypto-core`) to send any descriptor with `sendmsg`/`SCM_RIGHTS` over
   an IPC channel returns `EOPNOTSUPP`; no network-capable descriptor
   crosses the boundary. (If `SCM_RIGHTS` is forbidden on this channel,
   both `sendmsg` and `recvmsg` paths must enforce it.)
3. Assert `crypto-core` cannot gain `net` via `/dev/violet/sys` (e.g.
   `sys("consent net")` stays deny/no prompt) or by forking/execing the
   net worker's program under its own owner.

### 3.3 Negative tests — unauthorized peers

Use distinct apps in the same test image or scenario:

1. **No connect grant:** app `eavesdropper` (no `ipc:` lines) opens
   `/dev/violet/ipc/connect/net-worker` -> `EACCES` (not
   `ECONNREFUSED`; it must not be offered to the listener).
2. **One-sided grant:** app `other-client` has `ipc: connect net-worker`
   but `net-worker` has only `ipc: accept crypto-core` -> `EACCES`;
   `accept` on `net-worker` sees no connection from `other-client` and
   receives no bytes.
3. **Missing accept:** server app `net-worker` with no `ipc: accept` for
   a requesting client -> `EACCES`; listener open by a server with no
   `accept` grant -> `EACCES`.
4. **Wrong server owner:** app `rogue-server` opens
   `/dev/violet/ipc/listen/net-worker` -> `EACCES`; it cannot bind/impersonate
   another app's service name.
5. **Wrong service / traversal:** `crypto-core` tries
   `/dev/violet/ipc/connect/other-service`, `/dev/violet/ipc/connect/..`,
   `/dev/violet/ipc/listen/net-worker`, or an oversized/malformed name ->
   `EACCES`/`ENOENT` as specified (no cross-service access).
6. **Installed-origin denial:** `w.install("crypto-core",
   "ipc: connect net-worker")` (or a VMF1 manifest) does not grant the
   channel; connect returns `EACCES`; `Profile::parse(..., Origin::Installed)`
   drops/denies `ipc` grants. The same applies to a program outside the
   app's own `/apps/NAME` folder.
7. **Lifetime/stale capability:** close the listener -> new authorized
   connect gets `ECONNREFUSED`; re-open a listener after the previous
   server exits; an old accepted connection gets EOF/`ECONNRESET` and
   cannot be reused to reach the new server without a fresh grant check.
8. Assert denied attempts do not leak payload and log at most one
   concise `ipc: refused ...` line per refusal; no secret bytes.

### 3.4 Manifest/policy unit tests

Add checks to `runtime/open/tests/policy_host.rs` and
`system/sentinel/tests/sentinel_host.rs`:

- `read_manifest` accepts valid `ipc: connect/accept <peer>` lines and
  rejects unknown keys/peers, self-grant, wildcard, path separators,
  duplicate/over-limit entries, and malformed lines.
- `Profile::parse` preserves grants only for `Origin::Image`; installed
  and other origins get none; oversized manifests fall back to minimal.
- `ipc_allowed` requires both sides (connect on client, accept on server)
  and the exact peer names; missing either returns false; malformed
  request or a Sentinel reply with bad CRC/sequence/verdict fails closed
  (existing Sentinel tests model the failure injection).

### 3.5 QEMU guest acceptance (real syscall dispatch)

Extend `targets/qemu/test_system.py` (or its existing AArch64 policy test
apps in `targets/qemu64/test-apps`) without adding a new QEMU suite:

- Package small AArch64 test apps:
  - `ipc-crypto` with manifest `ipc: connect net-worker` (no `caps: net`);
  - `ipc-net` with manifest `caps: net` + `ipc: accept ipc-crypto`;
  - `ipc-eavesdrop` with no grants (and optionally a one-sided-grant
    client / rogue server).
- From the existing scripted boot, start `ipc-net` and `ipc-crypto` via
  Home (or the existing test launch mechanism); exercise the positive
  exchange and assert log lines:
  `ipc: authorized channel ok`, `ipc: crypto network denied
  (EACCES)`, and the peer's `ipc: unauthorized peer refused (EACCES)`.
- Assert the real syscall path does not allocate network slots or call
  the network bridge for the IPC exchange; assert `socket(AF_INET)` in
  `ipc-crypto` returns `EACCES`; assert unauthorized peers cannot open
  connect/listen; assert both apps exit 0 and the existing baseline
  `make test-system` checks remain passing. Re-run the Stage 0 baseline
  probe unchanged against the resulting image and confirm its recorded
  outcome/exit status remains valid.

### 3.6 Commands and exit criteria

```sh
cd $HOME/indigo/violetos
make test-unit                       # host integration + policy/sentinel tests
tests/integration/run.sh ipc         # focused positive/negative IPC host tests
make test-system                     # real AArch64 dispatch, bounded QEMU boot(s)
```

**Exit criteria:**

1. Positive: authorized `crypto-core` (`no net`) ↔ `net-worker` (`net`)
   exchange succeeds through `/dev/violet/ipc/*` without `Cap::Net`.
2. Negative network: `crypto-core` has `socket(AF_INET/AF_INET6)` denied
   and no network/Radio/DNS path; `SCM_RIGHTS` cannot move network
   sockets across the channel.
3. Negative peers: missing/one-sided grants, wrong owner, wrong service,
   path traversal, and installed-origin manifests are all refused; no
   connection or data reaches the server from unauthorized peers.
4. Manifest validation, Sentinel fail-closed behavior, lifecycle, and
   bounded memory/quotas tests pass in host integration; real QEMU dispatch
   passes in `make test-system`; Stage 0 baseline remains unchanged.

## 4. Out of scope / residual risk

- This prerequisite does **not** make the Open Runtime a non-TCB: it
  still parses syscalls and supplies policy inputs; a compromised Open
  Runtime can bypass app-level enforcement (`system/sentinel/README.md:5,34-40`;
  `runtime/open/README.md:140-143`). If Indigo's Stage 1 gate requires
  resistance to a compromised Open Runtime, VioletOS must also adopt
  supervisor-minted per-pair seL4 endpoint capabilities (or equivalent
  isolation) and validate them; record that separately rather than
  claiming this app-level manifest channel provides it.
- No Matrix protocol, OlmMachine, SQLite, UI, or identity keys are part of
  this prerequisite or this Stage 0/Phase 1 work.

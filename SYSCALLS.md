# SYSCALLS.md — VioletOS AArch64 Open Runtime syscall surface

Phase 1.1 / Stage 0 research record for Indigo (historical).

> **Historical snapshot (Stage 0).** The references below are to the Stage 0
> VioletOS pin `d9f05704` and Rust 1.91.1. Current pin: VioletOS `23da419e`,
> Rust 1.98.1, Stage 2 complete through CP4 at `main` `8088c7fa736e2cffb98214be139acda637cef84f` (see
> `README.md`).

- **VioletOS pin:** `Immortal-Protocols/VioletOS` commit
  `d9f0570444750935f523c82b4be00dde09140e4e` (2026-12-21).
- **Indigo toolchain:** Rust `1.91.1 (ed61e7d7e 2025-11-07)`, Cargo
  `1.91.1 (ea2d97820 2025-10-10)`, target
  `aarch64-unknown-linux-musl`, pinned in `rust-toolchain.toml`.
- **Method:** source inspection of the pinned VioletOS tree, plus one guest
  run of the `indigo-probe` binary in the AArch64 QEMU system image. Source
  semantics and guest results are kept separate below.

## 1. Dispatch model (source)

The AArch64 system image runs open apps under the Open Runtime
(`runtime/open/`), not a Linux kernel.

1. An AArch64 app executes `svc #0`; the runtime receives the fault in
   `runtime/open/mod.rs:1475` through `Runtime::enter64`
   (`runtime/open/abi64.rs:22`).
2. `runtime/arch/enter64.rs::translate` maps the AArch64 syscall number
   (from `runtime/arch/linux.rs`, 156 calls) to the AArch32 handler of the
   same meaning. 64-bit app addresses are preserved in the `wide` argument
   array and read with `runtime/open/syscall.rs::vargs`; they are never
   truncated to 32 bits (`enter64.rs:5-36`, `narrow`/`narrow_memory`).
3. AArch32 numbers are dispatched by the single match in
   `runtime/open/syscall.rs::dispatch` (around lines 464-1308).
4. Pointer-bearing structures are read in the app’s own layout for
   `WIDE_IN_DISPATCH` calls (`enter64.rs:79`: readv, writev, sigaltstack,
   rt_sigaction, rt_sigreturn, sendmsg, recvmsg, clone, execve), and fixed
   structures are converted after dispatch by `after64`/`compat.rs`
   (`abi64.rs:65`, `enter64.rs::sizes`/`convert`).
5. Unknown or unconverted AArch64 numbers return `ENOSYS` and log
   `unsupported AArch64 system call N (...)` (`abi64.rs:39-43`); unknown
   AArch32 numbers log `unsupported system call N` (`syscall.rs:1304`).
6. `runtime/arch/vdso64.rs` supplies `__kernel_clock_gettime` through
   `AT_SYSINFO_EHDR`: clocks 0, 1, 4, 5, 6, 7 are answered in the app
   without a syscall; other clocks fall back to AArch64 syscall 113.
7. The capability policy is decided by the Sentinel and enforced by the
   runtime from the app’s **owner name** (`runtime/open/manifest.rs:87-137`,
   `runtime/open/policy.rs`, `system/sentinel/decide.rs`). It is not a
   per-thread policy.

## 2. Syscalls required by the Indigo Stage 0/1 stack (source semantics)

| Syscall (AArch64 → handler) | Status | Semantics / bounds / errors | Source |
| --- | --- | --- | --- |
| `getrandom` (278 → 384) | Supported | Returns random bytes from the runtime HMAC_DRBG (SHA-256). At most 256 KiB per call; larger requests are short-counted. The whole destination range must be writable before any byte is written (`EFAULT`). Returns `EIO` if the DRBG is unseeded. Flags are not interpreted. Same generator as `/dev/urandom`, `AT_RANDOM`, and address layouts. | `runtime/open/syscall.rs:1192-1214`; `runtime/open/entropy.rs`; `runtime/open/sys.rs:674-695` |
| `/dev/urandom`, `/dev/random` (open/read) | Supported | `Kind::Random`; reads up to 64 KiB per call from the same HMAC_DRBG; `EIO` if unseeded. | `runtime/open/syscall.rs:1596`; `runtime/open/device.rs:3140-3148` |
| `clock_gettime` (113 → 403) | Supported | AArch64 vDSO answers MONOTONIC, MONOTONIC_RAW, MONOTONIC_COARSE, BOOTTIME, REALTIME, REALTIME_COARSE; other clocks use the syscall. `CLOCK_REALTIME` starts at image build time and SNTP may adjust it (three servers, two must agree within 2 s; QEMU log showed `time: synced=1 rounds 1/1 refused 0`). | `runtime/arch/vdso64.rs`; `runtime/open/syscall.rs:455-461,708-711`; `runtime/open/timesync.rs`; `runtime/open/sntp.rs` |
| `clock_getres` (114 → 406) | Supported (stub value) | Writes a 1 ns resolution timespec. | `runtime/open/syscall.rs:711-716` |
| `nanosleep` (101 → 407), `clock_nanosleep` (115 → 407) | Supported | Blocking sleep with a monotonic deadline (`Wait::Sleep`). | `runtime/open/syscall.rs:729,734-746` |
| `epoll_create1` (20 → 357), `epoll_ctl` (21 → 251), `epoll_pwait` (22 → 346) | Supported | Per-app interest list; level-triggered readiness plus edge-triggered `EPOLLET` special handling: `EPOLLOUT` is reported once for an edge and re-armed when a write would block, input remains level-triggered. `epoll_pwait` with timeout 0 polls, timeout > 0 blocks with a deadline. AArch64 `struct epoll_event` is 16 bytes, matching the runtime’s AArch32 ARM EABI layout for musl on both architectures. `epoll_pwait2` is not present in the call table. | `runtime/open/syscall.rs:1225-1237,2414-2460`; `runtime/open/device.rs:2941,3039-3110` |
| `eventfd2` (19 → 356) | Supported | 64-bit counter; `read` returns 8 bytes and resets to 0 (`EAGAIN` if 0); `write` adds 8 bytes; `EFD_NONBLOCK` honored. `EFD_SEMAPHORE` is not checked/implemented. | `runtime/open/syscall.rs:1239`; `runtime/open/device.rs:1883,2977,3219-3226` |
| `futex` (98 → 422) | Supported (subset) | `WAIT`/`WAIT_BITSET` (op 0/9), `WAKE`/`WAKE_BITSET` (1/10), `REQUEUE`/`CMP_REQUEUE` (3/4; wakes all as permitted spurious wakeups), `WAKE_OP` (5); private bit honored in op mask. Other operations return `ENOSYS`. Waiters are only within the same app slot. | `runtime/open/syscall.rs:1409-1440` |
| `timerfd_create` (85 → 350), `timerfd_settime` (86 → 411), `timerfd_gettime` (87 → 410) | **Stub: ENOSYS** | 350 is explicitly `ENOSYS`; 410/411 are not in the dispatch table and fall through to the unsupported-syscall `ENOSYS` path. Tokio must not depend on timerfd without a verified alternative (epoll deadline works). | `runtime/open/syscall.rs:1251,1301-1306`; `runtime/arch/linux.rs:76-78` |
| `pselect6` (72 → 413), `signalfd4`/`inotify_init1` (AArch32 355/360 path) | **Stub: ENOSYS** | Explicitly grouped with `142 \| 335 \| 413 => ENOSYS`; `350 \| 355 \| 360 => ENOSYS`. `ppoll` (73 → 414) and `poll` (168/336) are implemented. | `runtime/open/syscall.rs:1215-1224,1251` |
| `clone3` (435 → 435) | **Stub: ENOSYS** | Callers must fall back to `clone`. | `runtime/open/syscall.rs:506` |
| `clone` (220 → 120), `vfork`/`posix_spawn` path | Supported | `CLONE_VM` creates a user thread; clone without `CLONE_VM` copies the address space (fork); vfork blocks the parent until execve/exit; POSIX `std::process::Command` is covered by the AArch64 baseline test. | `runtime/open/syscall.rs:505,120-200,3660-3950` |
| `wait4` (260 → 114), `kill`/`tkill`/`tgkill` (129/130/131), `exit`/`exit_group` (93/94) | Supported | Signal/exit statuses, `SA_RESTART`, signal frames and 64-bit siginfo are in the AArch64 baseline. `waitid` (95 → 280) is **unconverted → ENOSYS**. | `runtime/open/syscall.rs:475-499,545-613`; `image/packages/violet_arch.py:34-35` |
| `rt_sigaction` (134 → 174), `rt_sigprocmask` (135 → 175), `rt_sigreturn` (139 → 173), `rt_sigtimedwait` (137 → 421), `sigaltstack` (132 → 186) | Supported | AArch64 signal gate/frame in `runtime/arch/signal64.rs`, layout handled in dispatch; `sigreturn` (old) is `ENOSYS`. | `runtime/open/syscall.rs:556-613`; `runtime/open/abi64.rs:100-280` |
| `openat` (56 → 322), `open` (5 → 5), `close` (57 → 6), `read` (63 → 3), `write` (64 → 4), `pread64`/`pwrite64` (67/68), `readv`/`writev` (65/66), `lseek` (62 → 19), `fstat`/`newfstatat` (80/79), `statfs`/`fstatfs`, `getdents64` (61) | Supported | File I/O is bounded to 1 MiB per call (`RW_SLICE`) and 1,024 iovecs; app memory is checked for read/write (`EFAULT`); `/data` is served through the file bridge (component 29) on AArch64. `openat2` (437) is handled with `flags` from `open_how`. `statx` returns `ENOSYS` and callers use `fstatat`. | `runtime/open/syscall.rs:768-813,910-1015`; `runtime/open/device.rs:23`; `runtime/open/README.md:66` |
| `fsync` (82 → 118), `fdatasync` (83 → 148), `sync` (81 → 36) | Supported | Writes back `/data` through Storage before returning; blocks as `Wait::Sync` while other apps are served; returns Storage errors. | `runtime/open/syscall.rs:1141-1157` |
| `ftruncate`/`truncate` (46/45), `fallocate` (47) | Supported | Per-file write/truncate bounded at 16 MiB (`EFBIG`) and `ENOSPC` when the runtime heap/file store cannot hold it; no per-app quota across files yet. | `runtime/open/syscall.rs:837-980,1105-1140`; `runtime/open/README.md:72` |
| `fcntl` (25 → 221) | Partial | `F_DUPFD`/`F_DUPFD_CLOEXEC`, `F_GETFD`/`F_SETFD`, `F_GETFL`/`F_SETFL`, `F_ADD_SEALS`/`F_GET_SEALS` implemented. `F_GETLK`/`F_SETLK`/`F_OFD_*` are **stubs that always grant/succeed** (no cross-process byte-range lock contention); unknown commands return `EINVAL`. | `runtime/open/syscall.rs:1898-1945` |
| `flock` (32 → 143) | **Stub: returns 0 (success), no locking** | Grouped with other no-op calls returning success. | `runtime/open/syscall.rs:1159` |
| `mmap` (222 → 192), `munmap` (215 → 91), `mprotect` (226 → 125), `mremap` (216 → 163), `madvise` (233 → 220), `brk` (214 → 45) | Supported with restrictions | W^X is enforced (`PROT_WRITE\|PROT_EXEC` refused unless a `jit` manifest capability and JIT region rules); file mappings are read into memory at `mmap` (immutable `/lib`/sealed bundle files can fault lazily); **shared mappings of ordinary files are not written back**; `memfd_create` shared mappings map the same `Shm` object; `PROT_NONE` reservations supported; region count and per-app page pool caps return `ENOMEM`; a 64 GiB `PROT_NONE` reservation is tested in the baseline. | `runtime/open/syscall.rs:2026-2245`; `runtime/open/vma.rs`; `targets/qemu/test_system.py` (`c64`) |
| `memfd_create` (279 → 385) | Supported | Anonymous memory-backed object with `F_ADD_SEALS`/`F_GET_SEALS` (`MFD_CLOEXEC`, `MFD_ALLOW_SEALING`), backed by the process manager’s `Shm`; descriptors are per app. | `runtime/open/syscall.rs:1274-1290,1921-1937`; `runtime/open/memory.rs` |
| `pipe2` (59 → 359) | Supported | Bounded pipe buffers: 64 KiB per pipe, 1 MiB per app; writes over 4 KiB may be partial; no `SIGPIPE` (returns `EPIPE`). | `runtime/open/syscall.rs:1241-1250`; `runtime/open/README.md:78` |
| `socket` (198 → 281) | Supported with cap | `AF_INET`/`AF_INET6` sockets require the app **owner** to hold `Cap::Net` (`EACCES`, or a user prompt for installed apps); `AF_UNIX` (`domain == 1`) is exempt. Loopback and network sockets both go through this check. | `runtime/open/syscall.rs:1293-1300`; `runtime/open/sockets.rs:160-220` |
| `socketpair` (199 → 288) | Supported | `AF_UNIX, SOCK_STREAM` byte-queue pair with `SOL_SOCKET`/`SCM_RIGHTS` FD passing, `MSG_CMSG_CLOEXEC`, `MSG_CTRUNC`; an AF_UNIX socket cannot be sent over its own connection (`EOPNOTSUPP`). No `AF_UNIX` pathname sockets. | `runtime/open/sockets.rs:160-175`; `runtime/open/README.md:96,143` |
| `bind` (200 → 282), `listen` (201 → 284), `accept`/`accept4` (202/242 → 285/366) | Supported | Ports < 1024 `EACCES`; loopback namespace is phone-wide; another app can reach a listener only if receiver manifest has `serve: apps`; wildcard listener reaches the network only with `serve: lan` and passes Violet Shield; backlog 8 loopback / 4 network; per-app connection and socket slot quotas apply. | `runtime/open/sockets.rs`; `runtime/open/loopback.rs`; `runtime/open/README.md:86` |
| `connect` (203 → 283) | Supported | Loopback connects stay inside the runtime; a connect to a `198.18.0.0/15` stand-in address is translated back to that app’s resolved name and handed to the network bridge (AArch64 component 28) / Radio / emulator relay; stale stand-in `EHOSTUNREACH`; no real IPv6 (only v4-mapped/loopback). | `runtime/open/sockets.rs`; `runtime/open/names.rs`; `runtime/open/README.md:85` |
| `sendto`/`recvfrom` (206/207 → 290/292), `sendmsg`/`recvmsg` (211/212 → 296/297), `shutdown` (210 → 293), `setsockopt`/`getsockopt` (208/209 → 294/295) | Supported | TCP/UDP streaming and datagrams; `SO_RCVTIMEO` (SOL_SOCKET 20/66) applies a read deadline; other options largely accepted; write on a socket goes through the Shield and per-owner socket slot; DNS UDP to `10.0.0.53:53` is intercepted and answered by `names::answer`. | `runtime/open/sockets.rs:160-260,890-930,1061+`; `runtime/open/names.rs:264-333` |
| DNS resolver behavior | Supported (IPv4 only) | `names::answer`: A questions get a stand-in address in `198.18.0.0/15` from a per-owner table (max 256 names/owner, 2,304 total); AAAA and other types get no records (or `NXDOMAIN` for invalid/numeric names); `localhost`/`.localhost` return loopback; questions >512 bytes or not a single question return no answer. Real name resolution happens at connect time on the network side. | `runtime/open/names.rs:1-50,264-333`; `runtime/open/README.md:85` |
| `ioctl` (29 → 54) | Partial | Device-specific (`/dev/violet/*`, GPU, terminal requests such as `FIONREAD`); unrecognized request returns `ENOTTY`. | `runtime/open/syscall.rs:1957-2020` |
| `uname` (160 → 122) | Supported (emulated identity) | Returns `Linux violet 6.1.0-violetos #1 VioletOS open runtime aarch64`. | `runtime/open/syscall.rs:1161-1170` |
| `seccomp` (277 → 383), `landlock_*` (444-446) | **Stub: accepted no-op** | `seccomp` SET_MODE_STRICT/SET_MODE_FILTER/GET_ACTION_AVAIL return 0 **without installing a filter**; Landlock version returns 1 and rule/restrict calls return 0 without enforcement. Do not rely on them for isolation. | `runtime/open/syscall.rs:1252-1272` |
| `getrlimit`/`setrlimit` (163/164 → prlimit64 369) | Partial | Reports fixed limits (e.g. 8 MiB stack, 1024/4096 fds); set returns 0. | `runtime/open/syscall.rs:1171-1186` |

### AArch64 calls explicitly unconverted (source)

`image/packages/violet_arch.py:34-35` records that AArch64 calls whose
structures are not converted answer `ENOSYS` and are logged. The list
includes `recvmmsg`, `sendmmsg`, `timer_create`, `waitid`, `itimers`,
`sigqueueinfo`, `preadv`/`pwritev`, `pselect6`, `execveat`, `clone3` (and
`settimeofday`, `sync_file_range`, `get_robust_list`, `rt_tgsigqueueinfo` in
the call table). `translate` has no case for them, so they reach the
`Layout::Words => ENOSYS` fallback (`runtime/arch/enter64.rs:293-294`).
`io_uring`, `rseq`, `epoll_pwait2`, `inotify`/`signalfd` and other syscalls
absent from `runtime/arch/linux.rs` fall through the unknown-call path and
return `ENOSYS`.

## 3. Entropy provenance (source, separate from the smoke test)

- The Open Runtime’s only generator is HMAC_DRBG over SHA-256
  (`runtime/open/entropy.rs`). `getrandom`, `/dev/urandom`, `AT_RANDOM`,
  stack/mmap layout randomness, app pointers guards and SNTP nonces all draw
  from it.
- At boot it is seeded **only from timer jitter**: `entropy::gather` samples
  the counter across yields until a conservative estimator credits 256 bits
  (or 32,768 samples are exhausted); each sample counts only when its step
  differs by at least two ticks from the previous eight steps
  (`runtime/open/entropy.rs:120-180`; `runtime/open/sys.rs:674-695`).
  Event arrival times from every syscall are stirred in afterwards
  (`runtime/open/syscall.rs:212-215`).
- `Drbg::reseed` exists as a hook for a hardware source, but **no hardware
  entropy source reaches the Open Runtime at boot** (`entropy.rs:14-16`,
  `runtime/open/README.md:72`, `runtime/open/sys.rs:684-685`). QEMU is
  launched with a virtio-rng device (`tools/run.py:147`), but the VioletOS
  guest has no driver that feeds it into the Open Runtime. Host resume
  snapshots can carry fresh host entropy through `resume.rs`/`mod.rs:2322`,
  which is not a normal boot seed and is not a hardware root of trust in the
  guest.
- `Drbg` refuses to output and `getrandom` returns `EIO` when unseeded; apps
  are not started when no seed can be obtained (`runtime/open/mod.rs:1030`;
  `runtime/open/sys.rs:684-688`).
- This is **not a validated entropy source**: the jitter estimator assumes
  sample steps are independent and a quiet device may fail to seed. See
  `THREAT_MODEL.md` and the blocker in `STAGE0_REPORT.md`.

## 4. App-to-app IPC and per-worker network isolation (source)

- **Per-worker network denial: not enforceable.** The `Cap::Net` check is
  `self.may(i, Cap::Net)` where `i` is the app slot
  (`runtime/open/syscall.rs:1293-1300`), and the profile is looked up from
  the app’s owner name (`runtime/open/manifest.rs:87-137`). Threads created
  with `clones`/`clone(CLONE_VM)` share one app slot and owner; forked
  children share the owner; there is no per-thread manifest or capability
  field. `seccomp`/`landlock` are no-ops (above), so a thread cannot drop
  its own network access. The guest probe confirms a worker thread in a
  `caps: net` app can still open a socket.
- **App-to-app IPC exists, but cannot give a zero-network crypto-core a
  channel as a separate app.**
  - `socketpair(AF_UNIX, SOCK_STREAM)` with `SCM_RIGHTS` works **within one
    app** (same `App::owner`), and forked children inherit it; there are no
    `AF_UNIX` pathname sockets (`runtime/open/README.md:96,143`).
  - Loopback TCP/UDP between different apps is reachable only when the
    receiver manifest declares `serve: apps` (`runtime/open/sockets.rs`
    `reaches`/`may_reach`, `runtime/open/loopback.rs`), and creates an
    `AF_INET` socket — which requires `Cap::Net` on **both** sides because
    `socket(AF_INET, ...)` goes through the capability check. `serve: apps`
    has no consent prompt and the loopback port namespace is shared
    (`runtime/open/README.md:143`).
  - `memfd_create`/shared memory and FD passing are scoped to an app/process
    tree; there is no cross-app shared-memory or FD-passing channel.
  - Therefore a separate crypto-core app with **zero** network capability
    cannot use loopback IPC to talk to a net-worker app, and the same-process
    split cannot keep a worker without network access. A shared `/data` file
    is not a secure or capability-isolated IPC channel.
- The Open Runtime itself is still shared TCB: it parses every syscall, may
  ask the process manager for copies of any app’s memory, writes app thread
  registers, and starts programs (`runtime/open/README.md:3` “Not done
  yet”; its own README lists “Isolation of apps from a compromised Open
  Runtime” as not done). So even separate apps are not protected from a
  compromised Open Runtime.
- The guest probe’s `stage=isolation` line records
  `worker_net_allowed=true same_app_loopback=true cap_scope=per_app`; this
  is evidence for the per-app-only policy, while the cross-app limitation
  above is verified by source inspection.

## 5. Guest test results (kept separate from source semantics)

**Baseline:** `make test-system` in the pinned VioletOS checkout completed
successfully (final line: `AArch64 system checked: verified boot ... Absent
on AArch64: nothing`). Full output: `baseline-test-system.log` (not
committed).

**Probe image/run:** `indigo-probe` was built as a static PIE
`aarch64-unknown-linux-musl` ELF, packaged into the AArch64 initfs as
`/apps/indigo-probe` with manifest `caps: net`, and launched from Home by
`run_probe.py` under QEMU `-accel tcg`.

Guest log (`probe-guest.log`, not committed):

```text
[open] entropy: seeded from timer jitter (256 bits credited to 4736 samples)
[open] time: synced=1 rounds 1/1 refused 0
home: opening indigo-probe
[open] started /apps/indigo-probe as pid 115 in 36 ms (220000 KiB free)
indigo-probe: stage=start arch=aarch64 host=matrix.org
indigo-probe: stage=getrandom result=ok bytes=32 distinct=true first8=ac92c40a815ebc10
indigo-probe: stage=urandom result=ok bytes=32 distinct=true
indigo-probe: stage=dns result=ok host=matrix.org ip=198.18.0.5 standin=true
indigo-probe: stage=tcp result=ok peer=198.18.0.5:443
indigo-probe: stage=tls result=ok version=TLSv1.3 cipher=TLS13_AES_256_GCM_SHA384 cert_verified=true
indigo-probe: stage=http result=ok status=200 path=/_matrix/client/versions body_bytes=1627 has_versions=true
indigo-probe: stage=isolation worker_net_allowed=true same_app_loopback=true cap_scope=per_app
indigo-probe: done exit=0
[open] indigo-probe (pid 115) exited with status 0 (2 ms to end)
```

- Guest exit status: **0** (`indigo-probe done exit=0`; runtime logged
  `exited with status 0`).
- `make test-system` baseline exit status: **0** (completed through the
  success line printed by `targets/qemu/test_system.py`).
- DNS returned the VioletOS per-app stand-in `198.18.0.5`; TCP connected to
  the stand-in, which the network bridge translated back to `matrix.org`;
  TLS negotiated TLS 1.3 with `TLS13_AES_256_GCM_SHA384` and certificate
  verification enabled via bundled webpki roots; `/_matrix/client/versions`
  returned HTTP 200 with a body containing `"versions"`.
- The `getrandom`/`/dev/urandom` lines are **smoke checks only** (two
  non-zero, distinct 32-byte draws). They do not prove secure seeding; the
  source-level provenance above is the evidence for the seed discussion.

## 6. Unverified / unknowns

- Full Tokio runtime behavior on this ABI is unverified (not yet in the
  skeleton). In particular `timerfd_*` is `ENOSYS`, `signalfd`/`inotify`/
  `pselect6`/`clone3` are missing, and `epoll` edge semantics are
  approximated; any Tokio/mio configuration must be tested in the guest
  before Stage 1.
- `SQLite` behavior is unverified and deliberately not implemented in
  Stage 0. `flock` is a no-op and `fcntl` byte-range locks always succeed;
  ordinary file `MAP_SHARED` mappings are not written back. An SQLite
  build with these calls must not assume POSIX locking or writeback mmap.
- Concurrent persistent HTTPS connections, MTU/fragmentation, TLS handshake
  latency distribution, and network-flap behavior were not measured in this
  Stage 0 run; the probe made one bounded TLS 1.3 request. The QEMU host
  relay dials asynchronously (`tools/net_relay.py`) and the network bridge
  has its own slot/queue limits (`services/net/README.md`), but these need
  a dedicated Stage 0/1 concurrency test.
- Real IPv6 is unsupported by VioletOS networking (IPv4-mapped/loopback
  forms only); any Matrix homeserver reached over IPv6-only would fail.
- Hardware entropy provenance of the boot seed is unverified (indeed no
  hardware source is wired into the Open Runtime).

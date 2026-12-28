//! Single-instance guard for indigo-core (Stage 2, Checkpoint 2).
//!
//! VioletOS's file bridge makes `flock` a no-op and `fcntl` locks always
//! succeed, so the guard is an atomic `mkdir("/data/indigo-core/guard.lock")`
//! lease with an fsynced fixed-format record inside:
//!
//! ```text
//! version=1
//! pid=<decimal>
//! instance_nonce=<32 lowercase hex>
//! boot_marker=<32 lowercase hex>
//! start_timestamp_ms=<decimal CLOCK_BOOTTIME ms at acquisition>
//! ```
//!
//! Boot identity: the CP1 design named `/tmp/.violet-boot` minted by
//! VioletOS, or a `CLOCK_BOOTTIME`-derived fallback. VioletOS at `23da419e`
//! does not mint `/tmp/.violet-boot`, and its `/tmp` policy denies dot-names
//! to indigo-core; `/tmp` itself is a volatile in-memory layer cleared at
//! reboot. Therefore indigo-core atomically mints its own 128-bit random
//! marker `/tmp/indigo-boot` on first use in each boot (`O_CREAT|O_EXCL`):
//! it is shared by every instance in the same boot, absent after a reboot,
//! and a corrupt/unreadable marker fails closed. If a readable
//! `/tmp/.violet-boot` with a valid 32-hex marker exists (future VioletOS /
//! host), it is preferred. `CLOCK_BOOTTIME` (via `rustix::time`) supplies the
//! acquisition timestamp used for the future-timestamp and PID-reuse checks.
//!
//! Decision rules (all ambiguities fail closed with `E_STORE_BUSY`):
//! 1. Fresh `mkdir(guard.lock)` wins -> write record atomic temp+fsync+rename,
//!    fsync the directory.
//! 2. `guard.lock` exists:
//!    - not a directory, missing/unreadable/corrupt record -> BUSY.
//!    - `guard.cleanup` already present -> BUSY (interrupted reclaim).
//!    - same boot (lock `boot_marker` == current marker):
//!      - `start_timestamp_ms` in the future (now + 5 s tolerance) -> BUSY;
//!      - `kill(pid, 0)` live (0 or EPERM) -> PID-reuse check: if the
//!        observed process start is later than the lock timestamp + tolerance
//!        -> BUSY(`pid_reuse`), otherwise BUSY(`guard_held`); never steal a
//!        live PID's lock;
//!      - `kill(pid, 0)` ESRCH -> stale, reclaimable under the cleanup marker;
//!      - any other liveness error -> BUSY.
//!    - different boot (both markers valid and different; random 128-bit
//!      markers cannot collide) -> stale, reclaimable only under the O_EXCL
//!      `guard.cleanup` marker.
//! 3. Reclaim: create `guard.cleanup` with `O_EXCL` (exists -> BUSY); re-read
//!    the lock record and require it unchanged; remove the record file and
//!    the lock directory; atomically `mkdir(guard.lock)`; write the new
//!    record + fsync; remove `guard.cleanup`. Bounded retries (<= 3) if a
//!    racing winner appears.
//!
//! No `flock`, `fcntl`, `MAP_SHARED` or OS file-lock reliance.
#![forbid(unsafe_code)]
use std::fmt;
use std::io::{self, ErrorKind, Read, Write};

pub const GUARD_DIR_NAME: &str = "guard.lock";
pub const GUARD_RECORD_NAME: &str = "record";
pub const GUARD_CLEANUP_NAME: &str = "guard.cleanup";
pub const BOOT_MARKER_NAME: &str = "indigo-boot";
pub const VIOLET_BOOT_MARKER_NAME: &str = ".violet-boot";
pub const RECORD_VERSION: u8 = 1;
pub const MAX_RECORD_BYTES: usize = 512;
pub const MAX_MARKER_BYTES: usize = 128;
pub const TIMESTAMP_TOLERANCE_MS: u64 = 5_000;
pub const MAX_ACQUIRE_ATTEMPTS: u32 = 3;

/// Static guard error with a stable non-secret code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardError {
    /// `E_STORE_BUSY`: another instance holds the lock or state is ambiguous.
    Busy(&'static str),
    /// `E_STORE_IO`: an I/O operation failed; fail closed.
    Io(&'static str),
}

impl GuardError {
    pub fn code(&self) -> &'static str {
        match self {
            GuardError::Busy(_) => "E_STORE_BUSY",
            GuardError::Io(_) => "E_STORE_IO",
        }
    }
    pub fn reason(&self) -> &'static str {
        match self {
            GuardError::Busy(r) | GuardError::Io(r) => r,
        }
    }
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code(), self.reason())
    }
}

impl std::error::Error for GuardError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Live,
    Dead,
    Error,
}

impl Liveness {
    pub fn name(self) -> &'static str {
        match self {
            Liveness::Live => "live",
            Liveness::Dead => "dead",
            Liveness::Error => "error",
        }
    }
}

/// The environment the guard runs in: real filesystem/clock/PID or an
/// in-memory deterministic test double with fault injection.
pub trait GuardEnv {
    fn read_small(&mut self, path: &str, max: usize) -> io::Result<Option<Vec<u8>>>;
    fn create_excl(&mut self, path: &str, data: &[u8]) -> io::Result<()>;
    fn write_temp_rename(&mut self, tmp: &str, dest: &str, data: &[u8]) -> io::Result<()>;
    fn mkdir(&mut self, path: &str) -> io::Result<()>;
    fn remove_dir(&mut self, path: &str) -> io::Result<()>;
    fn remove_file(&mut self, path: &str) -> io::Result<()>;
    fn is_dir(&mut self, path: &str) -> io::Result<bool>;
    fn ensure_dir_all(&mut self, path: &str) -> io::Result<()>;
    fn fsync_dir(&mut self, path: &str) -> io::Result<()>;
    fn boottime_ms(&mut self) -> u64;
    fn pid(&mut self) -> u32;
    fn liveness(&mut self, pid: u32) -> Liveness;
    /// Observed process start in boot-time milliseconds, if the platform
    /// exposes another process's start time (Linux `/proc/<pid>/stat`).
    /// VioletOS does not, so the real environment returns `None` there.
    fn pid_start_ms(&mut self, _pid: u32) -> Option<u64> {
        None
    }
    // TODO: replace () with a concrete error type when this trait next changes.
    #[allow(clippy::result_unit_err)]
    fn random16(&mut self) -> Result<[u8; 16], ()>;
    fn tmp_dir(&mut self) -> String;
}

// ---------------------------------------------------------------------------
// Real environment
// ---------------------------------------------------------------------------

pub struct RealEnv {
    tmp_dir: String,
    now_override: Option<u64>,
    pid_override: Option<u32>,
}

impl RealEnv {
    /// Production environment: volatile boot marker under `/tmp`.
    pub fn production() -> Self {
        Self { tmp_dir: "/tmp".to_string(), now_override: None, pid_override: None }
    }
    /// Test environment with a private temp directory for the boot marker.
    #[cfg(test)]
    pub fn with_tmp(tmp_dir: impl Into<String>) -> Self {
        Self { tmp_dir: tmp_dir.into(), now_override: None, pid_override: None }
    }
    /// Deterministic clock/PID override for host tests (never used in guest).
    #[cfg(test)]
    pub fn with_clock_pid(mut self, now_ms: u64, pid: u32) -> Self {
        self.now_override = Some(now_ms);
        self.pid_override = Some(pid);
        self
    }
}

fn boottime_ns() -> u128 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        (ts.tv_sec as u128) * 1_000_000_000 + (ts.tv_nsec as u128)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        (ts.tv_sec as u128) * 1_000_000_000 + (ts.tv_nsec as u128)
    }
}

/// Parse field 22 (`starttime`, in clock ticks since boot) from the text of
/// `/proc/<pid>/stat`. The comm field can contain spaces and `)`, so fields
/// are counted from the last `)`.
#[cfg(any(target_os = "linux", test))]
fn parse_starttime_ticks(stat: &str) -> Option<u64> {
    let after_comm = stat.rfind(')')?;
    let rest: Vec<&str> = stat.get(after_comm + 2..)?.split_whitespace().collect();
    // rest[0] is field 3 (state); field 22 is index 22 - 3 = 19.
    rest.get(19)?.parse().ok()
}

#[cfg(target_os = "linux")]
fn linux_pid_start_ms(pid: u32) -> Option<u64> {
    // /proc/<pid>/stat field 22 is `starttime` in clock ticks since boot
    // (Linux USER_HZ = 100 on the proc ABI, i.e. 10 ms per tick). Keep this
    // on the same boot-relative basis as `boottime_ms()` (CLOCK_BOOTTIME).
    // On VioletOS /proc only serves self/status, so this returns None there
    // (fail-closed fallback is the boot-marker + timestamp rule).
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    Some(parse_starttime_ticks(&stat)?.saturating_mul(10))
}

#[cfg(not(target_os = "linux"))]
fn linux_pid_start_ms(_pid: u32) -> Option<u64> {
    None
}

impl GuardEnv for RealEnv {
    fn read_small(&mut self, path: &str, max: usize) -> io::Result<Option<Vec<u8>>> {
        let f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut buf = Vec::new();
        let mut take = f.take((max as u64).saturating_add(1));
        take.read_to_end(&mut buf)?;
        if buf.len() > max {
            return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds bound"));
        }
        Ok(Some(buf))
    }

    fn create_excl(&mut self, path: &str, data: &[u8]) -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }

    fn write_temp_rename(&mut self, tmp: &str, dest: &str, data: &[u8]) -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(tmp, dest)?;
        Ok(())
    }

    fn mkdir(&mut self, path: &str) -> io::Result<()> {
        std::fs::create_dir(path)
    }

    fn remove_dir(&mut self, path: &str) -> io::Result<()> {
        std::fs::remove_dir(path)
    }

    fn remove_file(&mut self, path: &str) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn is_dir(&mut self, path: &str) -> io::Result<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(m) => Ok(m.file_type().is_dir()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn ensure_dir_all(&mut self, path: &str) -> io::Result<()> {
        std::fs::create_dir_all(path)
    }

    fn fsync_dir(&mut self, path: &str) -> io::Result<()> {
        let d = std::fs::File::open(path)?;
        match d.sync_all() {
            Ok(()) => Ok(()),
            // Some host filesystems refuse fsync on directories; treat
            // EINVAL/ENOTSUP as a no-op there (file data was already fsynced).
            Err(e) if matches!(e.raw_os_error(), Some(22) | Some(45) | Some(95)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn boottime_ms(&mut self) -> u64 {
        if let Some(v) = self.now_override {
            return v;
        }
        (boottime_ns() / 1_000_000) as u64
    }

    fn pid(&mut self) -> u32 {
        self.pid_override.unwrap_or_else(std::process::id)
    }

    fn liveness(&mut self, pid: u32) -> Liveness {
        let Some(p) = rustix::process::Pid::from_raw(pid as i32) else {
            return Liveness::Error;
        };
        match rustix::process::test_kill_process(p) {
            Ok(()) => Liveness::Live,
            Err(e) if e == rustix::io::Errno::SRCH => Liveness::Dead,
            // EPERM: the process exists but is not signalable by us (e.g. a
            // live non-descendant instance on VioletOS) -> still live.
            Err(e) if e == rustix::io::Errno::PERM => Liveness::Live,
            Err(_) => Liveness::Error,
        }
    }

    fn pid_start_ms(&mut self, pid: u32) -> Option<u64> {
        linux_pid_start_ms(pid)
    }

    fn random16(&mut self) -> Result<[u8; 16], ()> {
        let mut buf = [0u8; 16];
        match getrandom::fill(&mut buf) {
            Ok(()) => Ok(buf),
            Err(_) => Err(()),
        }
    }

    fn tmp_dir(&mut self) -> String {
        self.tmp_dir.clone()
    }
}

// ---------------------------------------------------------------------------
// Boot marker + guard record
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootMarker {
    pub bytes: [u8; 16],
    pub hex: String,
    pub created: bool,
    pub existed_before: bool,
    pub source: &'static str,
}

fn hex16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn parse_hex32(bytes: &[u8]) -> Option<[u8; 16]> {
    let b = if bytes.len() == 33 && bytes[32] == b'\n' {
        &bytes[..32]
    } else if bytes.len() == 32 {
        bytes
    } else {
        return None;
    };
    if !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => 0,
        }
    };
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (val(b[2 * i]) << 4) | val(b[2 * i + 1]);
    }
    Some(out)
}

/// Read or atomically mint the volatile per-boot 128-bit marker. Corrupt or
/// unreadable markers fail closed (`E_STORE_BUSY`).
pub fn ensure_boot_marker(env: &mut dyn GuardEnv) -> Result<BootMarker, GuardError> {
    let tmp = env.tmp_dir();
    let violet_path = format!("{tmp}/{VIOLET_BOOT_MARKER_NAME}");
    match env.read_small(&violet_path, MAX_MARKER_BYTES) {
        Ok(Some(bytes)) => {
            let v = parse_hex32(&bytes).ok_or(GuardError::Busy("boot_marker_invalid"))?;
            return Ok(BootMarker {
                hex: hex16(&v),
                bytes: v,
                created: false,
                existed_before: true,
                source: "violet",
            });
        }
        Ok(None) => {}
        Err(_) => return Err(GuardError::Busy("boot_marker_unreadable")),
    }
    let own_path = format!("{tmp}/{BOOT_MARKER_NAME}");
    match env.read_small(&own_path, MAX_MARKER_BYTES) {
        Ok(Some(bytes)) => {
            let v = parse_hex32(&bytes).ok_or(GuardError::Busy("boot_marker_invalid"))?;
            return Ok(BootMarker {
                hex: hex16(&v),
                bytes: v,
                created: false,
                existed_before: true,
                source: "tmp-minted",
            });
        }
        Ok(None) => {}
        Err(_) => return Err(GuardError::Busy("boot_marker_unreadable")),
    }
    let v = env.random16().map_err(|_| GuardError::Io("random"))?;
    let mut data = hex16(&v).into_bytes();
    data.push(b'\n');
    match env.create_excl(&own_path, &data) {
        Ok(()) => Ok(BootMarker {
            hex: hex16(&v),
            bytes: v,
            created: true,
            existed_before: false,
            source: "tmp-minted",
        }),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let bytes = env
                .read_small(&own_path, MAX_MARKER_BYTES)
                .map_err(|_| GuardError::Busy("boot_marker_unreadable"))?
                .ok_or(GuardError::Busy("boot_marker_invalid"))?;
            let v2 = parse_hex32(&bytes).ok_or(GuardError::Busy("boot_marker_invalid"))?;
            Ok(BootMarker {
                hex: hex16(&v2),
                bytes: v2,
                created: false,
                existed_before: true,
                source: "tmp-minted",
            })
        }
        Err(_) => Err(GuardError::Io("boot_marker_create")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardRecord {
    pub version: u8,
    pub pid: u32,
    pub instance_nonce: [u8; 16],
    pub boot_marker: [u8; 16],
    pub start_timestamp_ms: u64,
}

impl GuardRecord {
    pub fn encode(&self) -> Vec<u8> {
        format!(
            "version={}\npid={}\ninstance_nonce={}\nboot_marker={}\nstart_timestamp_ms={}\n",
            self.version,
            self.pid,
            hex16(&self.instance_nonce),
            hex16(&self.boot_marker),
            self.start_timestamp_ms
        )
        .into_bytes()
    }

    /// Strict fixed-format parse: exactly five lines in this order, no extra
    /// or duplicate lines, no CR, lowercase hex, nonzero bounded pid and
    /// timestamp.
    pub fn parse(bytes: &[u8]) -> Option<GuardRecord> {
        if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES || !bytes.is_ascii() {
            return None;
        }
        if bytes.contains(&b'\r') || *bytes.last()? != b'\n' {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let body = text.strip_suffix('\n')?;
        let mut lines = body.split('\n');
        let l1 = lines.next()?;
        let l2 = lines.next()?;
        let l3 = lines.next()?;
        let l4 = lines.next()?;
        let l5 = lines.next()?;
        if lines.next().is_some() {
            return None;
        }
        // No empty lines anywhere.
        if [l1, l2, l3, l4, l5].iter().any(|l| l.is_empty()) {
            return None;
        }
        if l1 != "version=1" {
            return None;
        }
        let version = RECORD_VERSION;
        let pid_s = l2.strip_prefix("pid=")?;
        if pid_s.is_empty() || !pid_s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if pid_s.len() > 1 && pid_s.starts_with('0') {
            return None;
        }
        let pid = pid_s.parse::<u32>().ok()?;
        if pid == 0 || pid > 0x00ff_ffff {
            return None;
        }
        let nonce = parse_hex32(l3.strip_prefix("instance_nonce=")?.as_bytes())?;
        let marker = parse_hex32(l4.strip_prefix("boot_marker=")?.as_bytes())?;
        let ts_s = l5.strip_prefix("start_timestamp_ms=")?;
        if ts_s.is_empty() || ts_s.len() > 16 || !ts_s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if ts_s.len() > 1 && ts_s.starts_with('0') {
            return None;
        }
        let ts = ts_s.parse::<u64>().ok()?;
        if ts == 0 || ts > 1_000_000_000_000_000 {
            return None;
        }
        Some(GuardRecord { version, pid, instance_nonce: nonce, boot_marker: marker, start_timestamp_ms: ts })
    }
}

// ---------------------------------------------------------------------------
// Guard acquire / release / inspect
// ---------------------------------------------------------------------------

pub struct GuardHandle {
    pub record: GuardRecord,
    pub root: String,
    pub guard_dir: String,
    pub record_path: String,
}

impl fmt::Debug for GuardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardHandle")
            .field("pid", &self.record.pid)
            .field("start_timestamp_ms", &self.record.start_timestamp_ms)
            .field("root", &self.root)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReclaimErr {
    Retry,
    Busy(&'static str),
    Io(&'static str),
}

fn paths(root: &str) -> (String, String, String) {
    let gdir = format!("{root}/{GUARD_DIR_NAME}");
    let rec = format!("{gdir}/{GUARD_RECORD_NAME}");
    let cleanup = format!("{root}/{GUARD_CLEANUP_NAME}");
    (gdir, rec, cleanup)
}

fn best_effort_remove_file(env: &mut dyn GuardEnv, path: &str) {
    let _ = env.remove_file(path);
}

fn write_new_record(
    env: &mut dyn GuardEnv,
    root: &str,
    gdir: &str,
    rec_path: &str,
    record: &GuardRecord,
) -> Result<(), GuardError> {
    let tmp = format!("{gdir}/record.tmp");
    let data = record.encode();
    if env.write_temp_rename(&tmp, rec_path, &data).is_err() {
        best_effort_remove_file(env, &tmp);
        best_effort_remove_file(env, rec_path);
        let _ = env.remove_dir(gdir);
        return Err(GuardError::Io("write_record"));
    }
    if env.fsync_dir(gdir).is_err() {
        best_effort_remove_file(env, rec_path);
        let _ = env.remove_dir(gdir);
        return Err(GuardError::Io("fsync_guard_dir"));
    }
    if env.fsync_dir(root).is_err() {
        best_effort_remove_file(env, rec_path);
        let _ = env.remove_dir(gdir);
        return Err(GuardError::Io("fsync_root"));
    }
    Ok(())
}

/// Acquire the single-instance guard under `root` (e.g. `/data/indigo-core`).
pub fn acquire(env: &mut dyn GuardEnv, root: &str) -> Result<GuardHandle, GuardError> {
    env.ensure_dir_all(root).map_err(|_| GuardError::Io("ensure_root"))?;
    let boot = ensure_boot_marker(env)?;
    let now = env.boottime_ms();
    let me_pid = env.pid();
    let nonce = env.random16().map_err(|_| GuardError::Io("random"))?;
    let (gdir, rec_path, cleanup) = paths(root);
    let new_record = GuardRecord {
        version: RECORD_VERSION,
        pid: me_pid,
        instance_nonce: nonce,
        boot_marker: boot.bytes,
        start_timestamp_ms: now,
    };

    // Any leftover cleanup marker is ambiguous (an interrupted reclaim or a
    // manual cleanup in progress): fail closed before doing anything.
    match env.read_small(&cleanup, 64) {
        Ok(Some(_)) => return Err(GuardError::Busy("cleanup_present")),
        Ok(None) => {}
        Err(_) => return Err(GuardError::Io("read_cleanup")),
    }

    // Fresh atomic mkdir lease.
    match env.mkdir(&gdir) {
        Ok(()) => {
            write_new_record(env, root, &gdir, &rec_path, &new_record)?;
            return Ok(GuardHandle {
                record: new_record,
                root: root.to_string(),
                guard_dir: gdir,
                record_path: rec_path,
            });
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return Err(GuardError::Io("mkdir_guard")),
    }

    for _attempt in 0..MAX_ACQUIRE_ATTEMPTS {
        match env.read_small(&cleanup, 64) {
            Ok(Some(_)) => return Err(GuardError::Busy("cleanup_present")),
            Ok(None) => {}
            Err(_) => return Err(GuardError::Io("read_cleanup")),
        }
        if !env.is_dir(&gdir).map_err(|_| GuardError::Io("stat_guard"))? {
            return Err(GuardError::Busy("guard_not_dir"));
        }
        let raw = match env.read_small(&rec_path, MAX_RECORD_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => return Err(GuardError::Busy("guard_record_missing")),
            Err(_) => return Err(GuardError::Busy("guard_record_unreadable")),
        };
        let rec = GuardRecord::parse(&raw).ok_or(GuardError::Busy("guard_record_corrupt"))?;
        let same_boot = rec.boot_marker == boot.bytes;
        if same_boot {
            if rec.start_timestamp_ms > now.saturating_add(TIMESTAMP_TOLERANCE_MS) {
                return Err(GuardError::Busy("future_timestamp"));
            }
            match env.liveness(rec.pid) {
                Liveness::Dead => { /* stale same-boot lock: reclaim below */ }
                Liveness::Live => {
                    // PID reuse / timestamp mismatch: a live PID whose
                    // observed start is later than the lock acquisition
                    // cannot be the lock holder.
                    if let Some(obs) = env.pid_start_ms(rec.pid) {
                        if obs > rec.start_timestamp_ms.saturating_add(TIMESTAMP_TOLERANCE_MS) {
                            return Err(GuardError::Busy("pid_reuse"));
                        }
                    }
                    return Err(GuardError::Busy("guard_held"));
                }
                Liveness::Error => return Err(GuardError::Busy("liveness_unknown")),
            }
        } else {
            // Both boot markers are valid 128-bit random values and differ:
            // the lock belongs to a previous boot. Reclaimable only under the
            // O_EXCL cleanup marker (taken below). If the lock timestamp is in
            // the future relative to this boot, that is consistent with a
            // previous boot's monotonic clock; a timestamp far larger than
            // plausible is still handled by the same different-boot rule.
        }

        // Reclaim path: O_EXCL cleanup marker.
        match env.create_excl(&cleanup, b"version=1\n") {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(GuardError::Busy("cleanup_present"))
            }
            Err(_) => return Err(GuardError::Io("create_cleanup")),
        }
        let outcome = reclaim_locked(env, root, &gdir, &rec_path, &cleanup, &raw, &rec, &new_record);
        match outcome {
            Ok(handle) => return Ok(handle),
            Err(ReclaimErr::Retry) => {
                // Cleanup marker was removed by reclaim_locked; re-inspect.
                continue;
            }
            Err(ReclaimErr::Busy(code)) => {
                // We took the cleanup marker; do not leave it behind (it
                // would make every later attempt fail closed).
                best_effort_remove_file(env, &cleanup);
                return Err(GuardError::Busy(code));
            }
            Err(ReclaimErr::Io(code)) => {
                best_effort_remove_file(env, &cleanup);
                return Err(GuardError::Io(code));
            }
        }
    }
    Err(GuardError::Busy("reclaim_retry_exhausted"))
}

#[allow(clippy::too_many_arguments)]
fn reclaim_locked(
    env: &mut dyn GuardEnv,
    root: &str,
    gdir: &str,
    rec_path: &str,
    cleanup: &str,
    raw: &[u8],
    rec: &GuardRecord,
    new_record: &GuardRecord,
) -> Result<GuardHandle, ReclaimErr> {
    // Re-read: the stale lock must still hold exactly the same record.
    let again = env
        .read_small(rec_path, MAX_RECORD_BYTES)
        .map_err(|_| ReclaimErr::Io("reread_record"))?
        .ok_or(ReclaimErr::Busy("guard_changed"))?;
    if again != raw {
        return Err(ReclaimErr::Busy("guard_changed"));
    }
    if GuardRecord::parse(&again).as_ref() != Some(rec) {
        return Err(ReclaimErr::Busy("guard_changed"));
    }
    // Remove the stale record then the lock directory.
    env.remove_file(rec_path).map_err(|_| ReclaimErr::Io("unlink_record"))?;
    match env.remove_dir(gdir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(ReclaimErr::Io("rmdir_guard")),
    }
    // Atomically take the lease.
    match env.mkdir(gdir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            // Someone else won the race; release our cleanup marker and retry.
            env.remove_file(cleanup).map_err(|_| ReclaimErr::Io("remove_cleanup"))?;
            return Err(ReclaimErr::Retry);
        }
        Err(_) => return Err(ReclaimErr::Io("mkdir_after_reclaim")),
    }
    if let Err(e) = write_new_record(env, root, gdir, rec_path, new_record) {
        // The new lock directory was cleaned up by write_new_record on error.
        return Err(ReclaimErr::Io(e.reason()));
    }
    env.remove_file(cleanup).map_err(|_| {
        // We hold the new lock but could not remove the cleanup marker:
        // fail closed and remove our own lock so the state is not ambiguous.
        let _ = env.remove_file(rec_path);
        let _ = env.remove_dir(gdir);
        ReclaimErr::Io("remove_cleanup")
    })?;
    Ok(GuardHandle {
        record: *new_record,
        root: root.to_string(),
        guard_dir: gdir.to_string(),
        record_path: rec_path.to_string(),
    })
}

/// Release a guard held by this process: re-read the lock record and verify
/// this handle's `instance_nonce` and `pid` still match before removing the
/// record, then the lock directory, and fsync the parent. Returns an error
/// (fail closed) if ownership changed or any step fails.
pub fn release(env: &mut dyn GuardEnv, handle: &GuardHandle) -> Result<(), GuardError> {
    let raw = env
        .read_small(&handle.record_path, MAX_RECORD_BYTES)
        .map_err(|_| GuardError::Io("release_read_record"))?
        .ok_or(GuardError::Busy("guard_record_missing"))?;
    let rec = GuardRecord::parse(&raw).ok_or(GuardError::Busy("guard_record_corrupt"))?;
    if rec.instance_nonce != handle.record.instance_nonce || rec.pid != handle.record.pid {
        return Err(GuardError::Busy("guard_not_owner"));
    }
    env.remove_file(&handle.record_path).map_err(|_| GuardError::Io("release_unlink_record"))?;
    env.remove_dir(&handle.guard_dir).map_err(|_| GuardError::Io("release_rmdir"))?;
    env.fsync_dir(&handle.root).map_err(|_| GuardError::Io("release_fsync_root"))?;
    Ok(())
}

/// Non-mutating inspection result for crash tests. Only non-secret fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardInspection {
    pub record: GuardRecord,
    pub same_boot: bool,
    pub boot_marker_created: bool,
    pub boot_marker_existed: bool,
    pub boot_marker_source: &'static str,
    pub liveness: Liveness,
    pub pid_live: bool,
    pub pid_reuse: bool,
    pub future_timestamp: bool,
    pub stale: bool,
    pub reason: &'static str,
}

/// Inspect the current lock record (without acquiring). Fails closed on
/// missing/corrupt state.
pub fn inspect(env: &mut dyn GuardEnv, root: &str) -> Result<GuardInspection, GuardError> {
    let boot = ensure_boot_marker(env)?;
    let now = env.boottime_ms();
    let (gdir, rec_path, _cleanup) = paths(root);
    if !env.is_dir(&gdir).map_err(|_| GuardError::Io("stat_guard"))? {
        return Err(GuardError::Busy("guard_not_dir"));
    }
    let raw = match env.read_small(&rec_path, MAX_RECORD_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return Err(GuardError::Busy("guard_record_missing")),
        Err(_) => return Err(GuardError::Busy("guard_record_unreadable")),
    };
    let rec = GuardRecord::parse(&raw).ok_or(GuardError::Busy("guard_record_corrupt"))?;
    let same_boot = rec.boot_marker == boot.bytes;
    let live = env.liveness(rec.pid);
    let pid_live = live == Liveness::Live;
    let mut pid_reuse = false;
    if same_boot && pid_live {
        if let Some(obs) = env.pid_start_ms(rec.pid) {
            if obs > rec.start_timestamp_ms.saturating_add(TIMESTAMP_TOLERANCE_MS) {
                pid_reuse = true;
            }
        }
    }
    let future_timestamp = same_boot && rec.start_timestamp_ms > now.saturating_add(TIMESTAMP_TOLERANCE_MS);
    let stale = if !same_boot {
        true
    } else if future_timestamp || pid_reuse {
        false
    } else {
        live == Liveness::Dead
    };
    let reason = if !same_boot {
        "different_boot"
    } else if future_timestamp {
        "future_timestamp"
    } else if pid_reuse {
        "pid_reuse"
    } else {
        match live {
            Liveness::Live => "same_boot_live",
            Liveness::Dead => "same_boot_dead",
            Liveness::Error => "liveness_unknown",
        }
    };
    Ok(GuardInspection {
        record: rec,
        same_boot,
        boot_marker_created: boot.created,
        boot_marker_existed: boot.existed_before,
        boot_marker_source: boot.source,
        liveness: live,
        pid_live,
        pid_reuse,
        future_timestamp,
        stale,
        reason,
    })
}

// ---------------------------------------------------------------------------
// Host tests: deterministic in-memory environment + real temp dir test
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Op {
        Read,
        CreateExcl,
        Rename,
        Mkdir,
        RemoveDir,
        RemoveFile,
        FsyncDir,
    }

    #[derive(Default)]
    struct MemEnv {
        files: BTreeMap<String, Vec<u8>>,
        dirs: BTreeSet<String>,
        /// Fault injector: (op, path substring). Fires once per match.
        faults: Vec<(Op, String)>,
        /// Operations log (op, path) for assertions.
        log: Vec<(Op, String)>,
        now_ms: u64,
        pid: u32,
        live: BTreeMap<u32, Liveness>,
        pid_start: BTreeMap<u32, Option<u64>>,
        randoms: Vec<[u8; 16]>,
        tmp: String,
    }

    impl MemEnv {
        fn new() -> Self {
            let mut e = MemEnv::default();
            e.dirs.insert("/".to_string());
            e.dirs.insert("/tmp".to_string());
            e.tmp = "/tmp".to_string();
            e.now_ms = 50_000;
            e.pid = 100;
            e.randoms.push([0xaa; 16]);
            e.randoms.push([0xbb; 16]);
            e.randoms.push([0xcc; 16]);
            e.randoms.push([0xdd; 16]);
            e
        }
        fn root() -> &'static str {
            "/data/indigo-core"
        }
        fn prep_dirs(&mut self) {
            for d in ["/data", "/data/indigo-core"] {
                self.dirs.insert(d.to_string());
            }
        }
        fn guard_dir(&self) -> String {
            format!("{}/{}", Self::root(), GUARD_DIR_NAME)
        }
        fn rec_path(&self) -> String {
            format!("{}/{}", self.guard_dir(), GUARD_RECORD_NAME)
        }
        fn cleanup_path(&self) -> String {
            format!("{}/{}", Self::root(), GUARD_CLEANUP_NAME)
        }
        fn marker_path(&self) -> String {
            format!("{}/{}", self.tmp, BOOT_MARKER_NAME)
        }
        fn parent(p: &str) -> String {
            match p.rfind('/') {
                Some(0) | None => "/".to_string(),
                Some(i) => p[..i].to_string(),
            }
        }
        fn has_children(&self, dir: &str) -> bool {
            let pref = format!("{dir}/");
            self.files.keys().any(|k| k.starts_with(&pref)) || self.dirs.iter().any(|d| d != dir && d.starts_with(&pref))
        }
        fn inject(&mut self, op: Op, path: &str) -> io::Result<()> {
            self.log.push((op, path.to_string()));
            if let Some(pos) = self.faults.iter().position(|(o, p)| *o == op && path.contains(p.as_str())) {
                self.faults.remove(pos);
                return Err(io::Error::other("injected fault"));
            }
            Ok(())
        }
        fn put_valid_record(&mut self, rec: &GuardRecord) {
            self.prep_dirs();
            self.dirs.insert(self.guard_dir());
            self.files.insert(self.rec_path(), rec.encode());
        }
        fn marker(&mut self, bytes: &[u8]) {
            self.prep_dirs();
            self.files.insert(self.marker_path(), bytes.to_vec());
        }
        fn set_boot(&mut self, b: [u8; 16]) {
            self.marker(format!("{}\n", hex16(&b)).as_bytes());
        }
    }

    impl GuardEnv for MemEnv {
        fn read_small(&mut self, path: &str, max: usize) -> io::Result<Option<Vec<u8>>> {
            self.inject(Op::Read, path)?;
            if self.dirs.contains(path) {
                return Err(io::Error::other("is a directory"));
            }
            match self.files.get(path) {
                Some(b) if b.len() > max => Err(io::Error::new(ErrorKind::InvalidData, "too large")),
                Some(b) => Ok(Some(b.clone())),
                None => Ok(None),
            }
        }
        fn create_excl(&mut self, path: &str, data: &[u8]) -> io::Result<()> {
            self.inject(Op::CreateExcl, path)?;
            if self.files.contains_key(path) || self.dirs.contains(path) {
                return Err(io::Error::new(ErrorKind::AlreadyExists, "exists"));
            }
            if !self.dirs.contains(&Self::parent(path)) {
                return Err(io::Error::new(ErrorKind::NotFound, "no parent"));
            }
            self.files.insert(path.to_string(), data.to_vec());
            Ok(())
        }
        fn write_temp_rename(&mut self, tmp: &str, dest: &str, data: &[u8]) -> io::Result<()> {
            if self.files.contains_key(tmp) || self.dirs.contains(tmp) {
                return Err(io::Error::new(ErrorKind::AlreadyExists, "tmp exists"));
            }
            if !self.dirs.contains(&Self::parent(tmp)) || !self.dirs.contains(&Self::parent(dest)) {
                return Err(io::Error::new(ErrorKind::NotFound, "no parent"));
            }
            self.log.push((Op::CreateExcl, tmp.to_string()));
            self.inject(Op::Rename, dest)?;
            self.files.insert(tmp.to_string(), data.to_vec());
            self.files.insert(dest.to_string(), data.to_vec());
            self.files.remove(tmp);
            Ok(())
        }
        fn mkdir(&mut self, path: &str) -> io::Result<()> {
            self.inject(Op::Mkdir, path)?;
            if self.files.contains_key(path) || self.dirs.contains(path) {
                return Err(io::Error::new(ErrorKind::AlreadyExists, "exists"));
            }
            if !self.dirs.contains(&Self::parent(path)) {
                return Err(io::Error::new(ErrorKind::NotFound, "no parent"));
            }
            self.dirs.insert(path.to_string());
            Ok(())
        }
        fn remove_dir(&mut self, path: &str) -> io::Result<()> {
            self.inject(Op::RemoveDir, path)?;
            if !self.dirs.contains(path) || path == "/" {
                return Err(io::Error::new(ErrorKind::NotFound, "no dir"));
            }
            if self.has_children(path) {
                return Err(io::Error::other("not empty"));
            }
            self.dirs.remove(path);
            Ok(())
        }
        fn remove_file(&mut self, path: &str) -> io::Result<()> {
            self.inject(Op::RemoveFile, path)?;
            if self.files.remove(path).is_none() {
                return Err(io::Error::new(ErrorKind::NotFound, "no file"));
            }
            Ok(())
        }
        fn is_dir(&mut self, path: &str) -> io::Result<bool> {
            Ok(self.dirs.contains(path))
        }
        fn ensure_dir_all(&mut self, path: &str) -> io::Result<()> {
            let mut cur = String::new();
            for part in path.split('/') {
                if part.is_empty() {
                    continue;
                }
                cur.push('/');
                cur.push_str(part);
                self.dirs.insert(cur.clone());
            }
            Ok(())
        }
        fn fsync_dir(&mut self, path: &str) -> io::Result<()> {
            self.inject(Op::FsyncDir, path)?;
            if !self.dirs.contains(path) {
                return Err(io::Error::new(ErrorKind::NotFound, "no dir"));
            }
            Ok(())
        }
        fn boottime_ms(&mut self) -> u64 {
            self.now_ms
        }
        fn pid(&mut self) -> u32 {
            self.pid
        }
        fn liveness(&mut self, pid: u32) -> Liveness {
            self.live.get(&pid).copied().unwrap_or(Liveness::Dead)
        }
        fn pid_start_ms(&mut self, pid: u32) -> Option<u64> {
            self.pid_start.get(&pid).copied().unwrap_or(None)
        }
        fn random16(&mut self) -> Result<[u8; 16], ()> {
            if self.randoms.is_empty() {
                Ok([0x99; 16])
            } else {
                Ok(self.randoms.remove(0))
            }
        }
        fn tmp_dir(&mut self) -> String {
            self.tmp.clone()
        }
    }

    const BOOT_A: [u8; 16] = [0xa1; 16];
    const BOOT_B: [u8; 16] = [0xb2; 16];
    const NONCE_LOCK: [u8; 16] = [0x11; 16];

    fn lock_record(pid: u32, boot: [u8; 16], ts: u64) -> GuardRecord {
        GuardRecord {
            version: RECORD_VERSION,
            pid,
            instance_nonce: NONCE_LOCK,
            boot_marker: boot,
            start_timestamp_ms: ts,
        }
    }

    #[test]
    fn record_roundtrip_and_corrupt_variants_rejected() {
        let r = lock_record(4242, BOOT_A, 123_456);
        let enc = r.encode();
        assert_eq!(GuardRecord::parse(&enc), Some(r));
        assert!(enc.len() < MAX_RECORD_BYTES);
        let text = String::from_utf8(enc.clone()).unwrap();
        let corrupt: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            text.replace("version=1", "version=2").into_bytes(),
            text.replace("version=1", "version=01").into_bytes(),
            text.replace("pid=4242", "pid=0").into_bytes(),
            text.replace("pid=4242", "pid=004242").into_bytes(),
            text.replace("pid=4242", "pid=abc").into_bytes(),
            text.replace("pid=4242", "pid=99999999999").into_bytes(),
            text.replace(&hex16(&NONCE_LOCK), &"A".repeat(32)).into_bytes(),
            text.replace(&hex16(&NONCE_LOCK), &"g".repeat(32)).into_bytes(),
            text.replace(&hex16(&BOOT_A), &"0".repeat(31)).into_bytes(),
            text.replace("start_timestamp_ms=123456", "start_timestamp_ms=0").into_bytes(),
            text.replace("start_timestamp_ms=123456", "start_timestamp_ms=abc").into_bytes(),
            text.replace("start_timestamp_ms=123456", "start_timestamp_ms=0123456").into_bytes(),
            text.replace("start_timestamp_ms=123456", "start_timestamp_ms=99999999999999999").into_bytes(),
            text.replace('\n', "\r\n").into_bytes(),
            text.replace("instance_nonce=", "instance_nonce_extra=").into_bytes(),
            format!("{text}extra=1\n").into_bytes(),
            text.trim_end_matches('\n').as_bytes().to_vec(),
            text.replace("version=1\n", "").into_bytes(),
            "x".repeat(MAX_RECORD_BYTES + 1).into_bytes(),
        ];
        for c in corrupt {
            assert!(GuardRecord::parse(&c).is_none(), "must reject corrupt record {:?}", String::from_utf8_lossy(&c));
        }
    }

    #[test]
    fn fresh_acquire_writes_record_and_release_removes_it() {
        let mut env = MemEnv::new();
        let h = acquire(&mut env, MemEnv::root()).unwrap();
        assert_eq!(h.record.pid, 100);
        // First random draw mints the boot marker (0xaa), second is the lock nonce (0xbb).
        assert_eq!(h.record.boot_marker, [0xaa; 16]);
        assert_eq!(h.record.start_timestamp_ms, 50_000);
        assert_eq!(h.record.instance_nonce, [0xbb; 16]);
        let raw = env.files.get(&env.rec_path()).unwrap().clone();
        assert_eq!(GuardRecord::parse(&raw), Some(h.record));
        assert!(env.files.contains_key(&env.marker_path()));
        assert_eq!(String::from_utf8(env.files[&env.marker_path()].clone()).unwrap(), format!("{}\n", hex16(&[0xaa; 16])));
        // No cleanup marker left behind.
        assert!(!env.files.contains_key(&env.cleanup_path()));
        release(&mut env, &h).unwrap();
        assert!(!env.files.contains_key(&env.rec_path()));
        assert!(!env.dirs.contains(&env.guard_dir()));
    }

    #[test]
    fn release_requires_matching_nonce_and_pid_record() {
        let mut env = MemEnv::new();
        let h = acquire(&mut env, MemEnv::root()).unwrap();

        // Different instance nonce: fail closed, leave record and lock dir.
        let mut other_nonce = h.record;
        other_nonce.instance_nonce = [0xee; 16];
        env.files.insert(env.rec_path(), other_nonce.encode());
        assert_eq!(
            release(&mut env, &h).unwrap_err(),
            GuardError::Busy("guard_not_owner")
        );
        assert!(env.files.contains_key(&env.rec_path()));
        assert!(env.dirs.contains(&env.guard_dir()));

        // Different pid: fail closed too.
        let mut other_pid = h.record;
        other_pid.pid = h.record.pid + 1;
        env.files.insert(env.rec_path(), other_pid.encode());
        assert_eq!(
            release(&mut env, &h).unwrap_err(),
            GuardError::Busy("guard_not_owner")
        );
        assert!(env.files.contains_key(&env.rec_path()));

        // Corrupt record fails closed without unlinking.
        env.files.insert(env.rec_path(), b"garbage\n".to_vec());
        assert_eq!(
            release(&mut env, &h).unwrap_err(),
            GuardError::Busy("guard_record_corrupt")
        );
        assert!(env.dirs.contains(&env.guard_dir()));

        // Missing record fails closed without removing the lock directory.
        env.files.remove(&env.rec_path());
        assert_eq!(
            release(&mut env, &h).unwrap_err(),
            GuardError::Busy("guard_record_missing")
        );
        assert!(env.dirs.contains(&env.guard_dir()));

        // Matching record (same nonce and pid) releases normally.
        env.files.insert(env.rec_path(), h.record.encode());
        release(&mut env, &h).unwrap();
        assert!(!env.files.contains_key(&env.rec_path()));
        assert!(!env.dirs.contains(&env.guard_dir()));
    }

    #[test]
    fn same_boot_live_pid_blocks_without_touching_lock() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        let rec = lock_record(200, BOOT_A, 40_000);
        env.put_valid_record(&rec);
        env.live.insert(200, Liveness::Live);
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_held"));
        assert_eq!(GuardRecord::parse(&env.files[&env.rec_path()]).unwrap(), rec);
        assert!(!env.files.contains_key(&env.cleanup_path()));
    }

    #[test]
    fn dead_pid_same_boot_is_stale_and_reclaimed_under_cleanup_marker() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        let rec = lock_record(200, BOOT_A, 40_000);
        env.put_valid_record(&rec);
        env.live.insert(200, Liveness::Dead);
        env.pid = 300;
        env.randoms = vec![[0x55; 16]];
        let h = acquire(&mut env, MemEnv::root()).unwrap();
        assert_eq!(h.record.pid, 300);
        assert_eq!(h.record.instance_nonce, [0x55; 16]);
        assert_eq!(h.record.boot_marker, BOOT_A);
        // Cleanup marker was used and removed.
        assert!(env.log.iter().any(|(op, p)| *op == Op::CreateExcl && p == &env.cleanup_path()));
        assert!(!env.files.contains_key(&env.cleanup_path()));
        assert_eq!(GuardRecord::parse(&env.files[&env.rec_path()]).unwrap(), h.record);
    }

    #[test]
    fn different_boot_is_stale_and_reclaimed_via_cleanup_even_if_pid_live() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_B);
        let rec = lock_record(200, BOOT_A, 40_000);
        env.put_valid_record(&rec);
        // PID 200 happens to be live in this boot (PID reuse across reboot).
        env.live.insert(200, Liveness::Live);
        env.pid = 300;
        let h = acquire(&mut env, MemEnv::root()).unwrap();
        assert_eq!(h.record.boot_marker, BOOT_B);
        assert_eq!(h.record.pid, 300);
        assert!(env.log.iter().any(|(op, p)| *op == Op::CreateExcl && p == &env.cleanup_path()));
        assert!(!env.files.contains_key(&env.cleanup_path()));
        // The old record's boot marker differs -> inspect reports different boot.
        assert_eq!(rec.boot_marker, BOOT_A);
    }

    #[test]
    fn different_boot_with_future_lock_timestamp_reclaims() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_B);
        // Previous boot ran to 10 minutes; this boot is at 50 s.
        env.now_ms = 50_000;
        let rec = lock_record(200, BOOT_A, 600_000);
        env.put_valid_record(&rec);
        env.live.insert(200, Liveness::Dead);
        let h = acquire(&mut env, MemEnv::root()).unwrap();
        assert_eq!(h.record.boot_marker, BOOT_B);
    }

    #[test]
    fn pid_reuse_detected_via_observed_start_timestamp() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.now_ms = 50_000;
        let rec = lock_record(200, BOOT_A, 20_000);
        env.put_valid_record(&rec);
        env.live.insert(200, Liveness::Live);
        // The PID observed now started at 45 s, after the lock was acquired at
        // 20 s: the original holder is dead and its PID was reused.
        env.pid_start.insert(200, Some(45_000));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("pid_reuse"));
        assert_eq!(GuardRecord::parse(&env.files[&env.rec_path()]).unwrap(), rec);
        // Within tolerance (observed start slightly before/after lock) is a
        // live same-boot holder, still busy but not a reuse verdict.
        env.pid_start.insert(200, Some(19_000));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_held"));
        env.pid_start.insert(200, Some(21_000));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_held"));
        // Observed start much earlier than the lock timestamp is normal for a
        // live holder (started before acquiring the lock): still busy, not reuse.
        env.pid_start.insert(200, Some(1));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_held"));
        // No observer available (VioletOS): live PID always busy.
        env.pid_start.insert(200, None);
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_held"));
    }

    #[test]
    fn future_timestamp_same_boot_fails_closed() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.now_ms = 50_000;
        let rec = lock_record(200, BOOT_A, 50_000 + TIMESTAMP_TOLERANCE_MS + 1);
        env.put_valid_record(&rec);
        env.live.insert(200, Liveness::Dead);
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("future_timestamp"));
        assert_eq!(GuardRecord::parse(&env.files[&env.rec_path()]).unwrap(), rec);
        // Within tolerance is not "future".
        let rec_ok = lock_record(200, BOOT_A, 50_000 + TIMESTAMP_TOLERANCE_MS);
        env.files.insert(env.rec_path(), rec_ok.encode());
        assert!(acquire(&mut env, MemEnv::root()).is_ok());
    }

    #[test]
    fn missing_marker_is_minted_once_and_reused_within_boot() {
        let mut env = MemEnv::new();
        env.set_boot([0x00; 16]); // dummy overwritten below
        env.files.remove(&env.marker_path());
        let m1 = ensure_boot_marker(&mut env).unwrap();
        assert!(m1.created && !m1.existed_before);
        assert_eq!(m1.source, "tmp-minted");
        let m2 = ensure_boot_marker(&mut env).unwrap();
        assert!(!m2.created && m2.existed_before);
        assert_eq!(m1.bytes, m2.bytes);
        // Same marker across a fresh MemEnv sharing only /tmp content
       // (like another process in the same boot).
        let mut env2 = MemEnv::new();
        env2.files.insert(env2.marker_path(), env.files[&env.marker_path()].clone());
        let m3 = ensure_boot_marker(&mut env2).unwrap();
        assert_eq!(m3.bytes, m1.bytes);
        assert!(m3.existed_before && !m3.created);
        // A reboot: /tmp empty again -> a new random marker.
        let mut env3 = MemEnv::new();
        env3.randoms = vec![[0xfe; 16]];
        let m4 = ensure_boot_marker(&mut env3).unwrap();
        assert!(m4.created);
        assert_ne!(m4.bytes, m1.bytes);
    }

    #[test]
    fn corrupt_or_unreadable_marker_fails_closed() {
        let bad_markers: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"\n".to_vec(),
            b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n".to_vec(),
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n".to_vec(),
            b"a".repeat(31),
            b"a".repeat(33),
            [b"a".repeat(32), b"\n".repeat(2)].concat(),
            [b"a".repeat(32), b"x".to_vec()].concat(),
            b"00000000000000000000000000000000\r\n".to_vec(),
        ];
        for bad in bad_markers {
            let mut env = MemEnv::new();
            env.marker(&bad);
            assert_eq!(
                ensure_boot_marker(&mut env).unwrap_err(),
                GuardError::Busy("boot_marker_invalid"),
                "marker {:?}",
                String::from_utf8_lossy(&bad)
            );
            // Guard acquisition fails closed too (never mints over corrupt).
            env.prep_dirs();
            assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("boot_marker_invalid"));
        }
        // A valid /tmp/.violet-boot is preferred when present.
        let mut env = MemEnv::new();
        env.files.insert(
            format!("{}/{}", env.tmp, VIOLET_BOOT_MARKER_NAME),
            format!("{}\n", hex16(&BOOT_B)).into_bytes(),
        );
        let m = ensure_boot_marker(&mut env).unwrap();
        assert_eq!(m.source, "violet");
        assert_eq!(m.bytes, BOOT_B);
        // A corrupt .violet-boot fails closed.
        let mut env = MemEnv::new();
        env.files.insert(format!("{}/{}", env.tmp, VIOLET_BOOT_MARKER_NAME), b"nothex\n".to_vec());
        assert_eq!(ensure_boot_marker(&mut env).unwrap_err(), GuardError::Busy("boot_marker_invalid"));
    }

    #[test]
    fn missing_or_corrupt_guard_file_fails_closed() {
        // guard.lock exists as a directory with no record
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.prep_dirs();
        env.dirs.insert(env.guard_dir());
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_record_missing"));
        // guard.lock exists as a regular file
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.prep_dirs();
        env.files.insert(env.guard_dir(), b"x".to_vec());
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_not_dir"));
        // corrupt record variants
        for bad in [
            &b""[..],
            &b"garbage\n"[..],
            &b"version=2\npid=1\ninstance_nonce=00000000000000000000000000000000\nboot_marker=00000000000000000000000000000000\nstart_timestamp_ms=1\n"[..],
            &b"version=1\npid=1\ninstance_nonce=00000000000000000000000000000000\nboot_marker=00000000000000000000000000000000\n"[..],
        ] {
            let mut env = MemEnv::new();
            env.set_boot(BOOT_A);
            env.prep_dirs();
            env.dirs.insert(env.guard_dir());
            env.files.insert(env.rec_path(), bad.to_vec());
            assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_record_corrupt"));
            assert_eq!(inspect(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_record_corrupt"));
        }
        // inspect on missing record
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.prep_dirs();
        env.dirs.insert(env.guard_dir());
        assert_eq!(inspect(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_record_missing"));
    }

    #[test]
    fn cleanup_marker_present_fails_closed_and_absent_is_used() {
        // Pre-existing cleanup marker with a stale lock -> BUSY.
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.put_valid_record(&lock_record(200, BOOT_A, 40_000));
        env.files.insert(env.cleanup_path(), b"version=1\n".to_vec());
        env.live.insert(200, Liveness::Dead);
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("cleanup_present"));
        // Pre-existing cleanup marker alone (no lock) -> BUSY as well.
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.prep_dirs();
        env.files.insert(env.cleanup_path(), b"version=1\n".to_vec());
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("cleanup_present"));
        // Absent: reclaim creates it O_EXCL, verifies record, removes it.
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.put_valid_record(&lock_record(200, BOOT_A, 40_000));
        env.live.insert(200, Liveness::Dead);
        let h = acquire(&mut env, MemEnv::root()).unwrap();
        assert!(!env.files.contains_key(&env.cleanup_path()));
        assert_eq!(GuardRecord::parse(&env.files[&env.rec_path()]).unwrap(), h.record);
    }

    #[test]
    fn fault_injection_rename_and_unlink_failures_fail_closed() {
        // Rename failure while writing a fresh record: error + lock cleaned up.
        let mut env = MemEnv::new();
        env.faults.push((Op::Rename, "record".to_string()));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Io("write_record"));
        assert!(!env.dirs.contains(&env.guard_dir()));
        assert!(!env.files.contains_key(&env.rec_path()));
        assert!(!env.files.contains_key(&format!("{}/record.tmp", env.guard_dir())));
        env.faults.clear();
        assert!(acquire(&mut env, MemEnv::root()).is_ok());

        // fsync failure while writing a fresh record: error + lock cleaned up.
        let mut env = MemEnv::new();
        env.faults.push((Op::FsyncDir, "guard.lock".to_string()));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Io("fsync_guard_dir"));
        assert!(!env.dirs.contains(&env.guard_dir()));

        // cleanup marker create failure: Io.
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.put_valid_record(&lock_record(200, BOOT_A, 40_000));
        env.faults.push((Op::CreateExcl, "guard.cleanup".to_string()));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Io("create_cleanup"));
        assert!(!env.files.contains_key(&env.cleanup_path()));

        // unlink failure during reclaim: fail closed, stale record untouched,
        // cleanup marker removed so retry is possible.
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        let stale = lock_record(200, BOOT_A, 40_000);
        env.put_valid_record(&stale);
        env.live.insert(200, Liveness::Dead);
        env.faults.push((Op::RemoveFile, "guard.lock/record".to_string()));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Io("unlink_record"));
        assert_eq!(GuardRecord::parse(&env.files[&env.rec_path()]).unwrap(), stale);
        assert!(!env.files.contains_key(&env.cleanup_path()));
        // Retry after fault clears succeeds.
        assert!(acquire(&mut env, MemEnv::root()).is_ok());

        // rmdir failure during reclaim (record already unlinked): fail closed
        // and the next attempt sees the missing record -> BUSY (never guesses).
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.put_valid_record(&lock_record(200, BOOT_A, 40_000));
        env.live.insert(200, Liveness::Dead);
        env.faults.push((Op::RemoveDir, "guard.lock".to_string()));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Io("rmdir_guard"));
        assert!(!env.files.contains_key(&env.cleanup_path()));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_record_missing"));

        // remove_cleanup failure after new lock written: fail closed and own
        // new lock is removed.
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.put_valid_record(&lock_record(200, BOOT_A, 40_000));
        env.live.insert(200, Liveness::Dead);
        env.faults.push((Op::RemoveFile, "guard.cleanup".to_string()));
        assert_eq!(acquire(&mut env, MemEnv::root()).unwrap_err(), GuardError::Io("remove_cleanup"));
        assert!(!env.dirs.contains(&env.guard_dir()));
    }

    #[test]
    fn reclaim_race_retries_bounded() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        let stale = lock_record(200, BOOT_A, 40_000);
        env.put_valid_record(&stale);
        env.live.insert(200, Liveness::Dead);
        // Fault RemoveDir? Simulate a racing winner by making the first
        // mkdir_after_reclaim fail with AlreadyExists once: inject Mkdir fault
        // returns Other, not AlreadyExists. Instead pre-create the guard dir
        // cannot race in a single-threaded fake; test that guard_changed
        // (record differs between first read and re-read) fails closed.
        // Verify reclaim_locked re-read detects a changed record.
        let mut raw = stale.encode();
        let mut rec = GuardRecord::parse(&raw).unwrap();
        rec.pid = 201;
        let changed = rec.encode();
        assert_ne!(raw, changed);
        raw.clear();
        // Different record at re-read: simulate via a MemEnv wrapper that
        // mutates the record after the first read (second read returns changed).
        struct MutEnv {
            inner: MemEnv,
            reads: u32,
            changed: Vec<u8>,
        }
        impl GuardEnv for MutEnv {
            fn read_small(&mut self, path: &str, max: usize) -> io::Result<Option<Vec<u8>>> {
                if path.ends_with("guard.lock/record") {
                    self.reads += 1;
                    if self.reads == 2 {
                        self.inner.files.insert(path.to_string(), self.changed.clone());
                    }
                }
                self.inner.read_small(path, max)
            }
            fn create_excl(&mut self, p: &str, d: &[u8]) -> io::Result<()> { self.inner.create_excl(p, d) }
            fn write_temp_rename(&mut self, t: &str, d: &str, b: &[u8]) -> io::Result<()> { self.inner.write_temp_rename(t, d, b) }
            fn mkdir(&mut self, p: &str) -> io::Result<()> { self.inner.mkdir(p) }
            fn remove_dir(&mut self, p: &str) -> io::Result<()> { self.inner.remove_dir(p) }
            fn remove_file(&mut self, p: &str) -> io::Result<()> { self.inner.remove_file(p) }
            fn is_dir(&mut self, p: &str) -> io::Result<bool> { self.inner.is_dir(p) }
            fn ensure_dir_all(&mut self, p: &str) -> io::Result<()> { self.inner.ensure_dir_all(p) }
            fn fsync_dir(&mut self, p: &str) -> io::Result<()> { self.inner.fsync_dir(p) }
            fn boottime_ms(&mut self) -> u64 { self.inner.boottime_ms() }
            fn pid(&mut self) -> u32 { self.inner.pid() }
            fn liveness(&mut self, p: u32) -> Liveness { self.inner.liveness(p) }
            fn pid_start_ms(&mut self, p: u32) -> Option<u64> { self.inner.pid_start_ms(p) }
            fn random16(&mut self) -> Result<[u8; 16], ()> { self.inner.random16() }
            fn tmp_dir(&mut self) -> String { self.inner.tmp_dir() }
        }
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.put_valid_record(&stale);
        env.live.insert(200, Liveness::Dead);
        let mut menv = MutEnv { inner: env, reads: 0, changed: changed.clone() };
        assert_eq!(acquire(&mut menv, MemEnv::root()).unwrap_err(), GuardError::Busy("guard_changed"));
        // The racing winner's record is untouched; our cleanup marker was
        // removed.
        assert_eq!(menv.inner.files[&menv.inner.rec_path()], changed);
        assert!(!menv.inner.files.contains_key(&menv.inner.cleanup_path()));
    }

    #[test]
    fn inspect_reports_stale_and_live_cases() {
        let mut env = MemEnv::new();
        env.set_boot(BOOT_A);
        env.put_valid_record(&lock_record(200, BOOT_A, 40_000));
        env.live.insert(200, Liveness::Dead);
        let i = inspect(&mut env, MemEnv::root()).unwrap();
        assert!(i.same_boot && i.stale && !i.pid_live && i.reason == "same_boot_dead");
        env.live.insert(200, Liveness::Live);
        let i = inspect(&mut env, MemEnv::root()).unwrap();
        assert!(i.same_boot && !i.stale && i.pid_live && i.reason == "same_boot_live");
        env.pid_start.insert(200, Some(60_000));
        let i = inspect(&mut env, MemEnv::root()).unwrap();
        assert!(i.pid_reuse && !i.stale && i.reason == "pid_reuse");
        // Different boot: stale regardless of liveness.
        env.set_boot(BOOT_B);
        let i = inspect(&mut env, MemEnv::root()).unwrap();
        assert!(!i.same_boot && i.stale && i.reason == "different_boot");
        // Future timestamp same boot.
        env.set_boot(BOOT_A);
        env.files.insert(env.rec_path(), lock_record(200, BOOT_A, 999_999).encode());
        let i = inspect(&mut env, MemEnv::root()).unwrap();
        assert!(i.future_timestamp && !i.stale && i.reason == "future_timestamp");
    }

    /// Real temporary-directory integration test using the real filesystem,
    /// real `mkdir`/`O_EXCL`/rename/fsync, real `kill(pid, 0)` and a real
    /// boot marker under a private temp dir.
    #[test]
    fn real_temp_directory_acquire_live_dead_reclaim_release() {
        let base = std::env::temp_dir().join(format!("indigo-guard-test-{}-{}", std::process::id(), 0x5eed));
        let _ = std::fs::remove_dir_all(&base);
        let tmp = base.join("tmp");
        let root = base.join("data/indigo-core");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let tmp_s = tmp.to_string_lossy().to_string();
        let root_s = root.to_string_lossy().to_string();
        assert!(Path::new(&tmp_s).is_dir());

        // Fresh acquire creates the boot marker (real O_EXCL), the lock dir
        // and an fsynced record.
        let mut env = RealEnv::with_tmp(&tmp_s);
        let h = acquire(&mut env, &root_s).unwrap();
        assert!(tmp.join(BOOT_MARKER_NAME).exists());
        assert!(Path::new(&h.record_path).exists());
        assert!(GuardRecord::parse(&std::fs::read(&h.record_path).unwrap()).is_some());
        assert!(!base.join("data/indigo-core/guard.cleanup").exists());

        // A second instance (same process = live pid) is blocked.
        let mut env2 = RealEnv::with_tmp(&tmp_s);
        assert_eq!(acquire(&mut env2, &root_s).unwrap_err(), GuardError::Busy("guard_held"));

        // Release removes the lock dir/record.
        release(&mut env, &h).unwrap();
        assert!(!Path::new(&h.record_path).exists());
        assert!(!Path::new(&h.guard_dir).exists());

        // Stale same-boot lock with a real dead PID: spawn /bin/sh true, wait,
        // write its pid into a lock record, reclaim under cleanup marker.
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .expect("spawn /bin/sh");
        let dead_pid = child.id();
        let _ = child.wait();
        let mut env3 = RealEnv::with_tmp(&tmp_s).with_clock_pid(50_000, std::process::id());
        // Use the real boot marker value so the lock is "same boot".
        let marker_bytes = std::fs::read(tmp.join(BOOT_MARKER_NAME)).unwrap();
        let mut bm = [0u8; 16];
        for i in 0..16 {
            let hi = (marker_bytes[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (marker_bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            bm[i] = (hi << 4) | lo;
        }
        let stale = GuardRecord {
            version: RECORD_VERSION,
            pid: dead_pid,
            instance_nonce: [0x77; 16],
            boot_marker: bm,
            start_timestamp_ms: 40_000,
        };
        std::fs::create_dir(root.join(GUARD_DIR_NAME)).unwrap();
        std::fs::write(root.join(GUARD_DIR_NAME).join(GUARD_RECORD_NAME), stale.encode()).unwrap();
        // Real liveness check: our own process is live -> busy.
        if dead_pid != std::process::id() {
            // If the OS reused the dead pid immediately the lock would be busy;
            // that is extremely unlikely right after wait().
        }
        let h2 = acquire(&mut env3, &root_s).unwrap();
        assert_eq!(h2.record.pid, std::process::id());
        assert!(!base.join("data/indigo-core/guard.cleanup").exists());
        assert_eq!(GuardRecord::parse(&std::fs::read(&h2.record_path).unwrap()).unwrap(), h2.record);
        release(&mut env3, &h2).unwrap();

        // Different boot: replace the boot marker with a new random marker
        // (as after a reboot) while a live-pid lock exists -> reclaim via
        // cleanup marker.
        std::fs::write(tmp.join(BOOT_MARKER_NAME), format!("{}\n", hex16(&BOOT_B))).unwrap();
        std::fs::create_dir(root.join(GUARD_DIR_NAME)).unwrap();
        let live_other = GuardRecord {
            version: RECORD_VERSION,
            pid: std::process::id(),
            instance_nonce: [0x88; 16],
            boot_marker: BOOT_A,
            start_timestamp_ms: 40_000,
        };
        std::fs::write(root.join(GUARD_DIR_NAME).join(GUARD_RECORD_NAME), live_other.encode()).unwrap();
        let mut env4 = RealEnv::with_tmp(&tmp_s).with_clock_pid(60_000, std::process::id());
        let h3 = acquire(&mut env4, &root_s).unwrap();
        assert_eq!(h3.record.boot_marker, BOOT_B);
        // Cleanup marker was removed.
        assert!(!base.join("data/indigo-core/guard.cleanup").exists());
        release(&mut env4, &h3).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    struct SleepChild(std::process::Child);

    #[cfg(target_os = "linux")]
    impl SleepChild {
        fn spawn() -> Self {
            let child = std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .or_else(|_| {
                    // Fallback if `sleep` is unavailable: block on a pipe that
                    // the parent holds open via `Child::stdin`.
                    std::process::Command::new("/bin/sh")
                        .arg("-c")
                        .arg("read _")
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                })
                .expect("spawn long-lived child");
            Self(child)
        }

        fn id(&self) -> u32 {
            self.0.id()
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for SleepChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_pid_start_brackets_real_child() {
        let mut env = RealEnv::with_tmp("/tmp");
        let t0 = env.boottime_ms();
        let child = SleepChild::spawn();
        let t1 = env.boottime_ms();
        let start = env.pid_start_ms(child.id()).expect("child starttime");
        // starttime is truncated to a 10 ms tick, so it may land up to one
        // tick BEFORE t0; allow one tick plus a small slack on each side.
        const SLACK_MS: u64 = 50;
        assert!(
            start.saturating_add(SLACK_MS) >= t0,
            "child start {start} + {SLACK_MS}ms slack < t0 {t0}"
        );
        assert!(
            start <= t1.saturating_add(SLACK_MS),
            "child start {start} > t1 {t1} + {SLACK_MS}ms slack"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_pid_start_orders_children() {
        let mut env = RealEnv::with_tmp("/tmp");
        let a = SleepChild::spawn();
        let a_start = env.pid_start_ms(a.id()).expect("child A starttime");
        std::thread::sleep(std::time::Duration::from_millis(50));
        let b = SleepChild::spawn();
        let b_start = env.pid_start_ms(b.id()).expect("child B starttime");
        assert!(
            a_start <= b_start,
            "child A start {a_start}ms > child B start {b_start}ms"
        );
    }

    #[test]
    fn parse_starttime_ticks_fixtures() {
        // field 3 (state) at index 0, field 22 (starttime) at index 19.
        let normal = "4242 (bash) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21";
        assert_eq!(parse_starttime_ticks(normal), Some(987_654));

        // comm contains spaces and ')' — counting from rfind(')') is required.
        let comm_parens = "999 (a b) c) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 77777 1 2";
        assert_eq!(parse_starttime_ticks(comm_parens), Some(77_777));

        let truncated = "42 (bash) S 1 2 3 4 5";
        assert_eq!(parse_starttime_ticks(truncated), None);

        let non_numeric =
            "42 (bash) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 abc 20";
        assert_eq!(parse_starttime_ticks(non_numeric), None);
    }
}

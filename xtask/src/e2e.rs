//! Shared Rust helpers for the Stage 3 E2E and live-IPC QEMU journeys.
//!
//! The viewer scripts still run inside VioletOS's Python QEMU harness
//! (`tools/run.py` `run.main(viewer)`), reached through a small Rust-generated
//! Python shim; all host-side orchestration (image/provenance checks, staging,
//! retries, serial-log scanning, evidence aggregation and summaries) lives in
//! Rust.

use std::env;
use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SHIM: &str = r#"import sys, tempfile
from pathlib import Path
violet, image, script_path, cpio_path, status = sys.argv[1:6]
sys.path.insert(0, str(Path(violet) / "tools"))
sys.path.insert(0, str(Path(violet) / "image/packages"))
sys.path.insert(0, str(Path(violet) / "targets/qemu"))
try:
    import run, home_grid
except BaseException as exc:
    if isinstance(exc, ModuleNotFoundError):
        print("ModuleNotFoundError: " + str(exc), file=sys.stderr)
        sys.exit(97)
    raise
run.IMAGES["aarch64"] = Path(image)
try:
    src = Path(script_path).read_text()
    cpio = Path(cpio_path).read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        viewer = Path(tmp) / "input.py"
        viewer.write_text(home_grid.viewer(src, cpio))
        viewer.chmod(0o755)
        rc = run.main(str(viewer))
except BaseException as exc:
    if isinstance(exc, ModuleNotFoundError):
        print("ModuleNotFoundError: " + str(exc), file=sys.stderr)
        sys.exit(97)
    if status:
        with open(status, "w", encoding="utf-8") as f:
            f.write("EXC:" + str(exc))
        sys.exit(98)
    import traceback
    traceback.print_exc()
    sys.exit(99)
sys.exit(rc if isinstance(rc, int) else 0)
"#;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Code(i32),
    Exception(String),
}

pub(crate) fn resolve(p: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(p) {
        return canonical;
    }
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut cur = abs.clone();
    let mut tail = Vec::new();
    while !cur.exists() {
        match (
            cur.file_name().map(|s| s.to_os_string()),
            cur.parent().map(|s| s.to_path_buf()),
        ) {
            (Some(name), Some(parent)) => {
                tail.push(name);
                cur = parent;
            }
            _ => break,
        }
    }
    let mut out = fs::canonicalize(&cur).unwrap_or(cur);
    for name in tail.iter().rev() {
        out.push(name);
    }
    out
}

pub(crate) fn expanduser(arg: &str) -> PathBuf {
    if let Some(rest) = arg.strip_prefix("~/") {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    if arg == "~" {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(arg)
}

fn rand_hex() -> String {
    let mut bytes = [0u8; 8];
    if let Ok(mut file) = fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut bytes);
    }
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn temp_dir_700(tag: &str) -> PathBuf {
    let base = env::temp_dir();
    for _ in 0..100 {
        let path = base.join(format!("indigo-{tag}-{}", rand_hex()));
        if crate::fsutil::create_dir_700(&path).is_ok() {
            return path;
        }
    }
    eprintln!("xtask: cannot create temporary directory");
    exit(1)
}

pub(crate) fn remove_if_present(path: &Path) {
    let is_link = fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if is_link || path.exists() {
        let _ = fs::remove_file(path);
    }
}

pub(crate) fn pkill(marker: &str) {
    let _ = Command::new("pkill")
        .args(["-f", marker])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub(crate) fn read_lossy(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

pub(crate) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

pub(crate) fn resolve_image(arg: &str, prefix: &str) -> Result<PathBuf, String> {
    let p = expanduser(arg);
    if p.join("qemu64.json").exists() {
        return Ok(p);
    }
    if p.extension().map(|e| e == "img").unwrap_or(false) {
        if let Some(parent) = p.parent() {
            let alt = parent.join("sel4").join("qemu-aarch64");
            if alt.join("qemu64.json").exists() {
                println!(
                    "{prefix}: image path {} is a placeholder; using {}",
                    p.display(),
                    alt.display()
                );
                return Ok(alt);
            }
        }
    }
    Err(format!(
        "missing AArch64 image at {} (need qemu64.json + initfs.cpio)",
        p.display()
    ))
}

pub(crate) fn stage_image(image: &Path, persist: &Path, fresh_disk: bool) {
    crate::fsutil::create_dir_all_700(persist)
        .unwrap_or_else(|e| die(&format!("xtask: cannot create {}: {e}", persist.display())));
    for name in ["qemu64.bin", "qemu64.json", "initfs.cpio"] {
        let link = persist.join(name);
        remove_if_present(&link);
        let _ = std::os::unix::fs::symlink(resolve(&image.join(name)), &link);
    }
    if fresh_disk {
        for name in [
            "stopwatch.disk",
            "stopwatch.disk.rootkey",
            "stopwatch.disk.packages",
        ] {
            let path = persist.join(name);
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn call_shim(
    shim: &Path,
    violet: &Path,
    persist: &Path,
    script_path: &Path,
    cpio_path: &Path,
    status_path: &Path,
    envs: &[(String, String)],
) -> Outcome {
    let _ = fs::remove_file(status_path);
    let mut cmd = Command::new("python3");
    cmd.arg(shim)
        .arg(violet)
        .arg(persist)
        .arg(script_path)
        .arg(cpio_path)
        .arg(status_path);
    let mut has_arch = false;
    for (key, value) in envs {
        if key == "VIOLET_ARCH" {
            has_arch = true;
        }
        cmd.env(key, value);
    }
    if !has_arch {
        cmd.env("VIOLET_ARCH", "aarch64");
    }
    let code = match cmd.status() {
        Ok(status) => status.code().unwrap_or(-1),
        Err(err) => {
            eprintln!("xtask: cannot run python3: {err}");
            exit(1);
        }
    };
    if code == 97 {
        return Outcome::Code(97);
    }
    if code == 98 || code == 99 {
        let msg = fs::read_to_string(status_path).unwrap_or_default();
        let msg = msg.strip_prefix("EXC:").unwrap_or(&msg).to_string();
        return Outcome::Exception(msg);
    }
    Outcome::Code(code)
}

/// Run one scripted viewer boot through VioletOS's `tools/run.py`, retrying
/// raised harness exceptions up to `retries` attempts exactly like the old
/// `guest.run_viewer` (nonzero return codes are never retried).
pub(crate) fn run_viewer(
    violet: &Path,
    persist: &Path,
    cpio: &[u8],
    script: &str,
    envs: &[(String, String)],
    retries: u32,
) -> Result<i32, String> {
    let tmp = temp_dir_700("viewer");
    let shim = tmp.join("harness_shim.py");
    let script_path = tmp.join("viewer_source.py");
    let cpio_path = tmp.join("initfs.cpio");
    let status_path = tmp.join("shim-status.txt");
    fs::write(&shim, SHIM).unwrap_or_else(|e| die(&format!("xtask: cannot write shim: {e}")));
    fs::write(&script_path, script)
        .unwrap_or_else(|e| die(&format!("xtask: cannot write viewer source: {e}")));
    fs::write(&cpio_path, cpio).unwrap_or_else(|e| die(&format!("xtask: cannot write cpio: {e}")));
    let marker = persist
        .join("stopwatch.disk")
        .to_string_lossy()
        .into_owned();
    if retries > 1 {
        pkill(&marker);
        sleep(Duration::from_secs(1));
    }
    let attempts = retries.max(1);
    let mut result: Option<Result<i32, String>> = None;
    for attempt in 0..attempts {
        match call_shim(
            &shim,
            violet,
            persist,
            &script_path,
            &cpio_path,
            &status_path,
            envs,
        ) {
            Outcome::Code(code) => {
                result = Some(Ok(code));
                break;
            }
            Outcome::Exception(msg) => {
                if retries <= 1 {
                    result = Some(Err(msg));
                    break;
                }
                eprintln!(
                    "transient QEMU launch error (attempt {}): {}",
                    attempt + 1,
                    msg
                );
                pkill(&marker);
                sleep(Duration::from_secs(3));
                result = Some(Err(msg));
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    match result {
        Some(Ok(code)) => Ok(code),
        Some(Err(msg)) if retries <= 1 => Err(msg),
        _ => Err("QEMU failed to launch".to_string()),
    }
}

pub(crate) fn run_xtask_subcommand(
    root: &Path,
    args: &[&str],
    envs: &[(String, String)],
) -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| format!("cannot locate xtask binary: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.args(args).current_dir(root);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("cannot run xtask {}: {e}", args.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "xtask {} failed (status {})",
            args.join(" "),
            status.code().unwrap_or(-1)
        ))
    }
}

fn cpio_hex(bytes: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    usize::from_str_radix(text, 16).ok()
}

fn cpio_step(cpio: &[u8], at: usize) -> Option<(String, usize, usize, usize)> {
    if cpio.len() < at.saturating_add(6) || &cpio[at..at + 6] != b"070701" {
        return None;
    }
    if cpio.len() < at.saturating_add(110) {
        return None;
    }
    let size = cpio_hex(&cpio[at + 54..at + 62])?;
    let namesize = cpio_hex(&cpio[at + 94..at + 102])?;
    let nstart = at + 110;
    let nend = nstart
        .saturating_add(namesize.saturating_sub(1))
        .min(cpio.len());
    let name = String::from_utf8_lossy(&cpio[nstart..nend]).into_owned();
    let data = nstart.saturating_add(namesize).saturating_add(3) & !3;
    let next = data.saturating_add(size).saturating_add(3) & !3;
    Some((name, data, size, next))
}

/// Size of `target` in the newc cpio image, or -1 when absent (keeps the
/// largest match, matching `guest.cpio_file_size`).
pub(crate) fn cpio_file_size(cpio: &[u8], target: &str) -> i64 {
    let mut at = 0usize;
    let mut found = -1i64;
    while let Some((name, _data, size, next)) = cpio_step(cpio, at) {
        if name == "TRAILER!!!" {
            break;
        }
        if name == target {
            found = found.max(size as i64);
        }
        if next <= at {
            break;
        }
        at = next;
    }
    found
}

/// First entry named `target` in the newc cpio image (empty when absent,
/// matching the live-IPC runner's `cpio_file`).
pub(crate) fn cpio_file_bytes<'a>(cpio: &'a [u8], target: &str) -> &'a [u8] {
    let mut at = 0usize;
    while let Some((name, data, size, next)) = cpio_step(cpio, at) {
        if name == "TRAILER!!!" {
            break;
        }
        if name == target {
            let end = data.saturating_add(size).min(cpio.len());
            return &cpio[data.min(cpio.len())..end];
        }
        if next <= at {
            break;
        }
        at = next;
    }
    &[]
}

pub(crate) fn py_repr_str(s: &str) -> String {
    let mut out = String::from("'");
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

pub(crate) fn py_repr_list(items: &[String]) -> String {
    let body: Vec<String> = items.iter().map(|s| py_repr_str(s)).collect();
    format!("[{}]", body.join(", "))
}

pub(crate) fn scan_text(text: &str, needles: &[(&str, String)]) -> Vec<String> {
    needles
        .iter()
        .filter(|(_, needle)| !needle.is_empty() && text.contains(needle.as_str()))
        .map(|(label, _)| label.to_string())
        .collect()
}

pub(crate) fn scan_log(path: &Path, needles: &[(&str, String)]) -> Vec<String> {
    scan_text(&read_lossy(path), needles)
}

pub(crate) fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(0)
}

pub(crate) fn wait_port(port: u16, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(500),
        )
        .is_ok()
        {
            return true;
        }
        sleep(Duration::from_millis(100));
    }
    false
}

pub(crate) fn utc_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(crate) fn png_screenshots(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".png") {
                        Some(name)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

pub(crate) fn clear_journey_screenshots(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('0') && name.ends_with(".png") {
                let path = entry.path();
                if fs::symlink_metadata(&path).is_ok() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
}

pub(crate) fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(1)
}

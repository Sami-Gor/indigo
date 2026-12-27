//! Shared QEMU guest-runner harness for `cargo xtask probe`, `stage1` and
//! `stage2-cp1`..`stage2-cp4` (legacy alias: `cargo xtask run <kind> [image-dir]`).
//!
//! Ported from the retired root Python runners run_probe.py, run_stage1.py and
//! run_stage2_cp{1,2,3,4}.py. The
//! host-side logic is Rust: argument handling, image and initfs checks,
//! VioletOS home_grid tile ordering and icon geometry, viewer generation,
//! persistent-disk setup, retries, and the post-boot log comparisons and
//! secret scans. The viewer scripts themselves are embedded in
//! `stage_scripts.rs`.
//!
//! The viewer runs inside VioletOS's Python QEMU harness (tools/run.py
//! `run.main(viewer)` with `run.IMAGES["aarch64"]` patched), reached through a
//! small Python shim, because that harness is Python by construction. Every
//! process is spawned with `std::process::Command` and explicit arguments (no
//! shell); credentials and tokens from the test homeserver config are used
//! only as log-scan needles and are never printed.

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use serde_json::Value;

use crate::stage_scripts;

const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

const USAGE: &str = "usage: cargo xtask <probe|stage1|stage2-cp1|stage2-cp2|stage2-cp3|stage2-cp4> [image-dir]\n       cargo xtask run <probe|stage1|cp1|cp2|cp3|cp4> [image-dir]";

// ---------------------------------------------------------------- stage table

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Probe,
    Stage1,
    Cp1,
    Cp2,
    Cp3,
    Cp4,
}

impl Kind {
    fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "probe" => Kind::Probe,
            "stage1" => Kind::Stage1,
            "cp1" | "stage2-cp1" => Kind::Cp1,
            "cp2" | "stage2-cp2" => Kind::Cp2,
            "cp3" | "stage2-cp3" => Kind::Cp3,
            "cp4" | "stage2-cp4" => Kind::Cp4,
            _ => return None,
        })
    }

    fn spec(self) -> &'static StageSpec {
        match self {
            Kind::Probe => &PROBE_SPEC,
            Kind::Stage1 => &STAGE1_SPEC,
            Kind::Cp1 => &CP1_SPEC,
            Kind::Cp2 => &CP2_SPEC,
            Kind::Cp3 => &CP3_SPEC,
            Kind::Cp4 => &CP4_SPEC,
        }
    }
}

/// Per-stage differences mirrored from the Python runners.
struct StageSpec {
    /// Environment variable holding the guest log path in the viewer script.
    log_env: &'static str,
    /// Log file stem: `<prefix>-guest.log` or `<prefix>-boot<N>-guest.log`.
    log_prefix: &'static str,
    two_boot: bool,
    /// Required initfs entry (`guest.require_image(marker=...)`), when any.
    marker: Option<&'static str>,
    /// Top-level guest wait deadline from the embedded viewer script.
    guest_deadline_secs: u32,
    /// `guest.run_viewer(..., retries=...)` (1 = exceptions are fatal).
    retries: u32,
    /// Persistent disk directory under build/ for two-boot stages.
    persist_dir: Option<&'static str>,
}

const PROBE_SPEC: StageSpec = StageSpec {
    log_env: "INDIGO_PROBE_LOG",
    log_prefix: "probe",
    two_boot: false,
    marker: None,
    guest_deadline_secs: 180,
    retries: 1,
    persist_dir: None,
};

const STAGE1_SPEC: StageSpec = StageSpec {
    log_env: "INDIGO_STAGE1_LOG",
    log_prefix: "stage1",
    two_boot: false,
    marker: None,
    guest_deadline_secs: 180,
    retries: 1,
    persist_dir: None,
};

const CP1_SPEC: StageSpec = StageSpec {
    log_env: "INDIGO_CP1_LOG",
    log_prefix: "stage2-cp1",
    two_boot: false,
    marker: None,
    guest_deadline_secs: 180,
    retries: 1,
    persist_dir: None,
};

const CP2_SPEC: StageSpec = StageSpec {
    log_env: "INDIGO_CP2_LOG",
    log_prefix: "stage2-cp2",
    two_boot: true,
    marker: Some("etc/indigo/cp2-unlock"),
    guest_deadline_secs: 480,
    retries: 4,
    persist_dir: Some("cp2"),
};

const CP3_SPEC: StageSpec = StageSpec {
    log_env: "INDIGO_CP3_LOG",
    log_prefix: "stage2-cp3",
    two_boot: true,
    marker: Some("etc/indigo/test-config.json"),
    guest_deadline_secs: 480,
    retries: 4,
    persist_dir: Some("cp3"),
};

const CP4_SPEC: StageSpec = StageSpec {
    log_env: "INDIGO_CP4_LOG",
    log_prefix: "stage2-cp4",
    two_boot: true,
    marker: Some("etc/indigo/test-config.json"),
    guest_deadline_secs: 480,
    retries: 4,
    persist_dir: Some("cp4"),
};

fn stage_script(kind: Kind, boot: u32) -> String {
    let deadline = kind.spec().guest_deadline_secs;
    match kind {
        Kind::Probe => stage_scripts::probe_script(deadline),
        Kind::Stage1 => stage_scripts::stage1_script(deadline),
        Kind::Cp1 => stage_scripts::cp1_script(deadline),
        Kind::Cp2 => stage_scripts::cp2_script(boot, deadline),
        Kind::Cp3 => stage_scripts::cp3_script(boot, deadline),
        Kind::Cp4 => stage_scripts::cp4_script(boot, deadline),
    }
}

// ---------------------------------------------------------------- CLI / paths

#[derive(Debug, PartialEq, Eq)]
enum CliError {
    MissingCommand,
    UnknownCommand(String),
    UnexpectedArgument(String),
}

impl CliError {
    fn exit_code(&self) -> i32 {
        EXIT_USAGE
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::MissingCommand => write!(f, "xtask: missing stage command"),
            CliError::UnknownCommand(cmd) => write!(f, "xtask: unknown stage command '{cmd}'"),
            CliError::UnexpectedArgument(arg) => write!(f, "xtask: unexpected argument '{arg}'"),
        }
    }
}

/// Parse `<stage> [image-dir]` and legacy `run <kind> [image-dir]`.
fn parse_cli(args: &[String]) -> Result<(Kind, Option<PathBuf>), CliError> {
    let Some((first, rest)) = args.split_first() else {
        return Err(CliError::MissingCommand);
    };
    let (kind, rest) = if first == "run" {
        let Some((name, rest)) = rest.split_first() else {
            return Err(CliError::MissingCommand);
        };
        let Some(kind) = Kind::parse(name) else {
            return Err(CliError::UnknownCommand(name.clone()));
        };
        (kind, rest)
    } else {
        let Some(kind) = Kind::parse(first) else {
            return Err(CliError::UnknownCommand(first.clone()));
        };
        (kind, rest)
    };
    match rest {
        [] => Ok((kind, None)),
        [image] => Ok((kind, Some(PathBuf::from(image)))),
        [_, extra, ..] => Err(CliError::UnexpectedArgument(extra.clone())),
    }
}

pub(crate) fn is_command(name: &str) -> bool {
    name == "run" || Kind::parse(name).is_some()
}

/// VIOLETOS_DIR default and lookup order from the Python runners. The probe
/// runner always uses `<root>/violetos`; the others take VIOLETOS_DIR (even
/// when set empty, as Python `os.environ.get` does) or
/// `<root parent>/violetos-indigo-base`.
fn violet_dir(kind: Kind, root: &Path, env_violetos: Option<OsString>) -> PathBuf {
    if kind == Kind::Probe {
        root.join("violetos")
    } else {
        match env_violetos {
            Some(v) => PathBuf::from(v),
            None => root
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join("violetos-indigo-base"),
        }
    }
}

fn default_image_dir(violet: &Path) -> PathBuf {
    violet.join("build/sel4/qemu-aarch64")
}

fn resolve_image_dir(violet: &Path, cli: Option<&Path>) -> PathBuf {
    match cli {
        Some(path) => path.to_path_buf(),
        None => default_image_dir(violet),
    }
}

fn log_path(root: &Path, kind: Kind, boot: Option<u32>) -> PathBuf {
    let spec = kind.spec();
    let name = if spec.two_boot {
        format!("{}-boot{}-guest.log", spec.log_prefix, boot.unwrap_or(1))
    } else {
        format!("{}-guest.log", spec.log_prefix)
    };
    root.join(name)
}

fn persist_dir(root: &Path, kind: Kind) -> Option<PathBuf> {
    kind.spec()
        .persist_dir
        .map(|tag| root.join("build").join(tag).join("image"))
}

fn state_dir(root: &Path, env_state: Option<OsString>) -> PathBuf {
    match env_state {
        Some(v) => PathBuf::from(v),
        None => root.join("build/tmp/test-homeserver"),
    }
}

// ---------------------------------------------------------------- cpio / home grid

fn cpio_hex(bytes: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    usize::from_str_radix(text, 16).ok()
}

/// Parse one newc entry header at `at`, returning (name, data offset, size,
/// next entry offset).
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

/// Size of `target` in the newc cpio image, or -1 when absent (the Python
/// `guest.cpio_file_size`, which keeps the largest match).
fn cpio_file_size(cpio: &[u8], target: &str) -> i64 {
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

/// First entry named `target` (the Python `home_grid._cpio_file`).
fn cpio_entry<'a>(cpio: &'a [u8], target: &str) -> Option<&'a [u8]> {
    let mut at = 0usize;
    while let Some((name, data, size, next)) = cpio_step(cpio, at) {
        if name == "TRAILER!!!" {
            break;
        }
        if name == target {
            let start = data.min(cpio.len());
            let end = data.saturating_add(size).min(cpio.len());
            return cpio.get(start..end.max(start));
        }
        if next <= at {
            break;
        }
        at = next;
    }
    None
}

fn cpio_file(cpio: &[u8], target: &str) -> String {
    cpio_entry(cpio, target)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default()
}

/// Union of the VioletOS home_grid ORDER/ON_HOME tables across the pinned
/// checkout and the stage1/probe test patches. Entries not present in a given
/// image do not affect tile ordering; indigo-probe is present only in the
/// probe image and indigo-ui only in newer stage images.
const ORDER: &[&str] = &[
    "indigo-ui",
    "indigo-net",
    "indigo-core",
    "ipc-net",
    "ipc-crypto",
    "ipc-eavesdrop",
    "ipc-other",
    "ipc-rogue",
    "music",
    "locomo",
    "recorder",
    "calculator",
    "compass",
    "notes",
    "maps",
    "arcade",
    "chess",
    "meld",
    "health",
    "pixels",
    "violet-repos",
    "store",
    "settings",
    "community",
    "ladybird",
    "missions",
];

const ON_HOME: &[&str] = &[
    "music",
    "locomo",
    "recorder",
    "calculator",
    "compass",
    "notes",
    "faceplate-notes",
    "maps",
    "arcade",
    "health",
    "pixels",
    "store",
    "violet-repos",
    "settings",
    "missions",
    "abi64",
    "sounds",
    "ipc-net",
    "ipc-crypto",
    "ipc-eavesdrop",
    "ipc-other",
    "ipc-rogue",
    "indigo-core",
    "indigo-net",
    "indigo-ui",
    "indigo-probe",
];

const GAMES: &[&str] = &[
    "chess",
    "meld",
    "hypernova",
    "moonlander",
    "orbit",
    "stack",
    "bastion",
    "skybreak",
    "violetcity",
];

fn titled(cpio: &[u8]) -> Vec<String> {
    let text = cpio_file(cpio, "apps/.home");
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some((name, _)) = line.split_once('\t') {
            out.push(name.trim().to_string());
        }
    }
    out
}

fn manifests(cpio: &[u8]) -> Vec<String> {
    let text = cpio_file(cpio, "apps/.manifests");
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('@') {
            let name = rest.trim();
            if !name.is_empty() && !out.iter().any(|x| x == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// home_grid.apps(cpio) for the phone (studio=False).
fn home_apps(cpio: &[u8]) -> Vec<String> {
    let mut listed: Vec<String> = Vec::new();
    for name in titled(cpio) {
        let name = name.trim().to_string();
        if name.is_empty()
            || name == "home"
            || name == "agent"
            || name == "bitchat"
            || listed.contains(&name)
        {
            continue;
        }
        listed.push(name);
    }
    if listed.iter().any(|n| n == "music") {
        listed.retain(|n| n != "locomo");
    }
    if listed.iter().any(|n| n == "store") {
        listed.retain(|n| n != "violet-repos");
    }
    let mut ui: Vec<String> = ORDER
        .iter()
        .filter(|name| listed.iter().any(|l| l == **name))
        .map(|name| name.to_string())
        .collect();
    for name in &listed {
        if !ORDER.contains(&name.as_str()) {
            ui.push(name.clone());
        }
    }
    let mut image = manifests(cpio);
    image.push("community".into());
    let mut visible: Vec<String> = ui
        .into_iter()
        .filter(|name| {
            !GAMES.contains(&name.as_str())
                && (!image.contains(name) || ON_HOME.contains(&name.as_str()))
        })
        .collect();
    visible.push("suggest-community".into());
    visible
}

const STEP: i64 = 170;
const LEFT: i64 = 24;
const TOP: i64 = 80;
const SEAM: i64 = 8;

fn icon(index: usize) -> (i64, i64) {
    let i = index as i64;
    let (x, y, w, h) = ((i % 2) * 2, (i / 2) * 2, 2, 2);
    (
        LEFT + x * STEP + (w * STEP - SEAM) / 2,
        TOP + y * STEP + (h * STEP - SEAM) / 2,
    )
}

fn max_scroll(names: &[String]) -> i64 {
    let rows = (0..names.len())
        .map(|i| (i as i64 / 2) * 2 + 2)
        .max()
        .unwrap_or(0);
    (TOP + rows * STEP - SEAM + 56 - 1600).max(0)
}

/// home_grid.viewer(): returns (viewer text, HOME_ICONS, HOME_SCROLL_LIMIT).
fn viewer(script: &str, cpio: &[u8]) -> (String, String, String) {
    let names = home_apps(cpio);
    let icons = format!(
        "{{{}}}",
        names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let (x, y) = icon(i);
                format!(
                    "{}: [{x}, {y}]",
                    serde_json::to_string(name).unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let limit = max_scroll(&names).to_string();
    let lines: Vec<&str> = script.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .rposition(|l| l.starts_with("import "))
        .map(|i| i + 1)
        .unwrap_or(0);
    let mut out = String::new();
    out.push_str(&lines[..at].concat());
    out.push_str(stage_scripts::VIEWER);
    out.push_str(&lines[at..].concat());
    (out, icons, limit)
}

// ---------------------------------------------------------------- helpers

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn py_list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|n| format!("'{n}'"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn read_lossy(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

/// Python Path.resolve() (non-strict).
fn resolve(p: &Path) -> PathBuf {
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

fn remove_if_present(path: &Path) {
    let is_link = fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if is_link || path.exists() {
        let _ = fs::remove_file(path);
    }
}

fn pkill_args(marker: &str) -> [&str; 2] {
    ["-f", marker]
}

fn pkill(marker: &str) {
    let _ = Command::new("pkill")
        .args(pkill_args(marker))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn rand_hex() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 8];
    if let Ok(mut file) = fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut bytes);
    }
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

/// Private temporary directory (mode 0o700), removed by the caller.
fn temp_dir() -> PathBuf {
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let path = base.join(format!("indigo-runner-{}", rand_hex()));
        if crate::fsutil::create_dir_700(&path).is_ok() {
            return path;
        }
    }
    die("xtask: cannot create temporary directory")
}

const SHIM: &str = r#"import sys
from pathlib import Path
violet, image, viewer, status = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, str(Path(violet) / "tools"))
sys.path.insert(0, str(Path(violet) / "image/packages"))
sys.path.insert(0, str(Path(violet) / "targets/qemu"))
try:
    import run
except BaseException as exc:
    if isinstance(exc, ModuleNotFoundError):
        print("ModuleNotFoundError: " + str(exc), file=sys.stderr)
        sys.exit(97)
    raise
run.IMAGES["aarch64"] = Path(image)
try:
    rc = run.main(viewer)
except BaseException as exc:
    if isinstance(exc, ModuleNotFoundError):
        print("ModuleNotFoundError: " + str(exc), file=sys.stderr)
        sys.exit(97)
    if status:
        with open(status, "w") as f:
            f.write("EXC:" + str(exc))
        sys.exit(98)
    import traceback
    traceback.print_exc()
    sys.exit(99)
sys.exit(rc if isinstance(rc, int) else 0)
"#;

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Code(i32),
    Exception(String),
}

impl Outcome {
    fn exit_code(&self) -> i32 {
        match self {
            Outcome::Code(code) => *code,
            Outcome::Exception(_) => EXIT_FAILURE,
        }
    }
}

/// Run `attempt` up to `max_attempts` times, retrying only raised harness
/// exceptions (Python `guest.run_viewer` retries exceptions, never a nonzero
/// run.main return code). `on_exception` is called after each exception with
/// the 1-based attempt number.
fn run_with_retries(
    max_attempts: u32,
    mut attempt: impl FnMut(u32) -> Outcome,
    mut on_exception: impl FnMut(u32, &str),
) -> Result<i32, String> {
    let attempts = max_attempts.max(1);
    let mut last = String::new();
    for n in 0..attempts {
        match attempt(n) {
            Outcome::Code(code) => return Ok(code),
            Outcome::Exception(message) => {
                last = message;
                on_exception(n + 1, &last);
            }
        }
    }
    Err(last)
}

fn harness_args(
    shim: &Path,
    violet: &Path,
    image: &Path,
    viewer: &Path,
    status: Option<&Path>,
) -> Vec<OsString> {
    vec![
        shim.as_os_str().to_os_string(),
        violet.as_os_str().to_os_string(),
        image.as_os_str().to_os_string(),
        viewer.as_os_str().to_os_string(),
        status
            .map(|p| p.as_os_str().to_os_string())
            .unwrap_or_default(),
    ]
}

/// Environment for one viewer boot. Secrets never enter the child process
/// environment: VIOLET_NET_HOSTS only carries the host mapping, and test
/// homeserver credentials stay in the host-side log scanner.
fn stage_env(
    log_env: &str,
    log_path: &Path,
    icons: &str,
    limit: &str,
    net_hosts: Option<&str>,
) -> Vec<(String, String)> {
    let mut envs = vec![
        ("VIOLET_ARCH".to_string(), "aarch64".to_string()),
        (log_env.to_string(), log_path.to_string_lossy().into_owned()),
        ("HOME_ICONS".to_string(), icons.to_string()),
        ("HOME_SCROLL_LIMIT".to_string(), limit.to_string()),
    ];
    if let Some(hosts) = net_hosts {
        envs.push(("VIOLET_NET_HOSTS".to_string(), hosts.to_string()));
    }
    envs
}

fn call_harness(
    violet: &Path,
    image: &Path,
    viewer: &Path,
    shim: &Path,
    catch: bool,
    envs: &[(String, String)],
) -> Outcome {
    let status_path = viewer.with_file_name("shim-status.txt");
    let _ = fs::remove_file(&status_path);
    let status_arg = if catch {
        Some(status_path.as_path())
    } else {
        None
    };
    let args = harness_args(shim, violet, image, viewer, status_arg);
    let mut cmd = Command::new("python3");
    cmd.args(&args);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let status = cmd.status();
    let code = match status {
        Ok(status) => status.code().unwrap_or(-1),
        Err(err) => die(&format!("xtask: cannot run python3: {err}")),
    };
    if code == 98 {
        let msg = fs::read_to_string(&status_path).unwrap_or_default();
        return Outcome::Exception(msg.strip_prefix("EXC:").unwrap_or(&msg).to_string());
    }
    if code == 99 {
        return Outcome::Exception(String::new());
    }
    Outcome::Code(code)
}

fn write_viewer(dir: &Path, script: &str, cpio: &[u8]) -> (PathBuf, String, String) {
    let (text, icons, limit) = viewer(script, cpio);
    let path = dir.join("input.py");
    fs::write(&path, text).unwrap_or_else(|e| die(&format!("xtask: cannot write viewer: {e}")));
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
    (path, icons, limit)
}

// ---------------------------------------------------------------- log parsing

/// re.finditer of `indigo-core: <prefix> rel=(\S+) size=(\d+) sha256=([0-9a-f]{64})`.
fn parse_file_lines(text: &str, prefix: &str) -> BTreeMap<String, (u64, String)> {
    let mut out = BTreeMap::new();
    let head = format!("indigo-core: {prefix} rel=");
    let mut from = 0;
    while let Some(pos) = text[from..].find(&head) {
        let start = from + pos + head.len();
        from = start;
        let rest = &text[start..];
        let rel_len = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        if rel_len == 0 {
            continue;
        }
        let rel = &rest[..rel_len];
        let Some(after) = rest[rel_len..].strip_prefix(" size=") else {
            continue;
        };
        let digits = after
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after.len());
        if digits == 0 {
            continue;
        }
        let size: u64 = after[..digits].parse().unwrap_or(0);
        let Some(hash) = after[digits..].strip_prefix(" sha256=") else {
            continue;
        };
        if hash.len() < 64
            || !hash[..64]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            continue;
        }
        out.insert(rel.to_string(), (size, hash[..64].to_string()));
    }
    out
}

fn scan_text(text: &str, needles: &[(&str, String)]) -> Vec<String> {
    needles
        .iter()
        .filter(|(_, needle)| !needle.is_empty() && text.contains(needle.as_str()))
        .map(|(label, _)| label.to_string())
        .collect()
}

fn scan_log(path: &Path, needles: &[(&str, String)]) -> Vec<String> {
    scan_text(&read_lossy(path), needles)
}

fn py_sorted_keys(map: &BTreeMap<String, (u64, String)>) -> String {
    py_list(&map.keys().cloned().collect::<Vec<_>>())
}

// ---------------------------------------------------------------- execution

pub(crate) fn run_cli(args: &[String]) -> ! {
    match parse_cli(args) {
        Ok((kind, image)) => run_stage(kind, image.as_deref()),
        Err(err) => {
            eprintln!("{err}");
            eprintln!("{USAGE}");
            exit(err.exit_code());
        }
    }
}

fn run_stage(kind: Kind, image: Option<&Path>) -> ! {
    let root = resolve(&crate::repo_root());
    let violet = violet_dir(kind, &root, env::var_os("VIOLETOS_DIR"));
    // Module import happens before anything else in the Python scripts.
    if !violet.join("targets/qemu/home_grid.py").is_file() {
        die("ModuleNotFoundError: No module named 'home_grid'");
    }
    let image_arg = resolve_image_dir(&violet, image);
    if !image_arg.join("qemu64.json").exists() {
        die(&format!("missing AArch64 image at {}", image_arg.display()));
    }
    let cpio = fs::read(image_arg.join("initfs.cpio"))
        .unwrap_or_else(|e| die(&format!("xtask: cannot read initfs.cpio: {e}")));

    let names = home_apps(&cpio);
    if kind == Kind::Probe {
        if !contains(&cpio, b"apps/indigo-probe") {
            die("initfs.cpio has no apps/indigo-probe; build the probe image first");
        }
        if !contains(&cpio, b"@indigo-probe\n") {
            die("initfs.cpio has no @indigo-probe manifest; the app would be denied net");
        }
        if !names.iter().any(|n| n == "indigo-probe") {
            die(&format!(
                "Home grid does not list indigo-probe: {}",
                py_list(&names)
            ));
        }
    } else {
        for app in ["indigo-core", "indigo-net"] {
            if cpio_file_size(&cpio, &format!("apps/{app}")) <= 0 {
                die(&format!(
                    "initfs.cpio has no apps/{app}; build the image first"
                ));
            }
            if !contains(&cpio, format!("@{app}\n").as_bytes()) {
                die(&format!(
                    "initfs.cpio has no @{app} manifest; mutual IPC grant missing"
                ));
            }
        }
        if let Some(marker) = kind.spec().marker {
            if cpio_file_size(&cpio, marker) < 0 {
                die(&format!(
                    "initfs.cpio has no {marker}; package the image first"
                ));
            }
        }
        for app in ["indigo-core", "indigo-net"] {
            if !names.iter().any(|n| n == app) {
                die(&format!(
                    "Home grid does not list {app}: {}",
                    py_list(&names)
                ));
            }
        }
    }

    let shim_dir = temp_dir();
    let shim = shim_dir.join("harness_shim.py");
    fs::write(&shim, SHIM).unwrap_or_else(|e| die(&format!("xtask: cannot write shim: {e}")));

    let code = if kind.spec().two_boot {
        two_boot(&root, &violet, kind, &image_arg, &cpio, &shim)
    } else {
        one_boot(&root, &violet, kind, &image_arg, &cpio, &shim)
    };
    let _ = fs::remove_dir_all(&shim_dir);
    exit(code)
}

fn one_boot(
    root: &Path,
    violet: &Path,
    kind: Kind,
    image_arg: &Path,
    cpio: &[u8],
    shim: &Path,
) -> i32 {
    let tmp = temp_dir();
    let image = tmp.join("image");
    crate::fsutil::create_dir_700(&image).unwrap_or_else(|e| die(&format!("xtask: {e}")));
    for name in ["qemu64.bin", "qemu64.json", "initfs.cpio"] {
        let _ = std::os::unix::fs::symlink(resolve(&image_arg.join(name)), image.join(name));
    }
    let log = log_path(root, kind, None);
    let script = stage_script(kind, 1);
    let (viewer_path, icons, limit) = write_viewer(&tmp, &script, cpio);
    let envs = stage_env(kind.spec().log_env, &log, &icons, &limit, None);
    let outcome = call_harness(violet, &image, &viewer_path, shim, false, &envs);
    let _ = fs::remove_dir_all(&tmp);
    match &outcome {
        Outcome::Code(0) => {}
        Outcome::Exception(message) => {
            if !message.is_empty() {
                eprintln!("{message}");
            }
            return outcome.exit_code();
        }
        Outcome::Code(code) => die(&format!("run.main returned {code}")),
    }
    println!("guest log verified: {}", log.display());
    0
}

fn two_boot(
    root: &Path,
    violet: &Path,
    kind: Kind,
    image_arg: &Path,
    cpio: &[u8],
    shim: &Path,
) -> i32 {
    let spec = kind.spec();
    let Some(persist) = persist_dir(root, kind) else {
        die("xtask: not a two-boot stage");
    };
    let mut net_hosts: Option<String> = None;
    let mut cfg = Value::Null;
    if matches!(kind, Kind::Cp3 | Kind::Cp4) {
        let state = state_dir(root, env::var_os("TEST_HOMESERVER_STATE"));
        let mapping = state.join("mapping.json");
        let config_path = state.join("test-config.json");
        if !mapping.exists() || !config_path.exists() {
            die(&format!(
                "missing test homeserver state under {}; run cargo xtask homeserver start and cargo xtask homeserver test-config",
                state.display()
            ));
        }
        net_hosts = Some(read_lossy(&mapping).trim().to_string());
        cfg = serde_json::from_str(&read_lossy(&config_path))
            .unwrap_or_else(|e| die(&format!("json error: {e}")));
    }
    crate::fsutil::create_dir_all_700(&persist)
        .unwrap_or_else(|e| die(&format!("xtask: cannot create {}: {e}", persist.display())));
    for name in ["qemu64.bin", "qemu64.json", "initfs.cpio"] {
        let link = persist.join(name);
        remove_if_present(&link);
        let _ = std::os::unix::fs::symlink(resolve(&image_arg.join(name)), &link);
    }
    // Fresh disk for boot 1; the same disk file is reused for boot 2.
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

    let mut logs: BTreeMap<u32, PathBuf> = BTreeMap::new();
    for boot in [1u32, 2] {
        let tmp = temp_dir();
        let log = log_path(root, kind, Some(boot));
        if log.exists() {
            let _ = fs::remove_file(&log);
        }
        let script = stage_script(kind, boot);
        let (viewer_path, icons, limit) = write_viewer(&tmp, &script, cpio);
        let envs = stage_env(spec.log_env, &log, &icons, &limit, net_hosts.as_deref());
        let disk_marker = persist
            .join("stopwatch.disk")
            .to_string_lossy()
            .into_owned();
        pkill(&disk_marker);
        sleep(Duration::from_secs(1));
        let result = run_with_retries(
            spec.retries,
            |_| call_harness(violet, &persist, &viewer_path, shim, true, &envs),
            |attempt, message| {
                eprintln!("transient QEMU launch error (attempt {attempt}): {message}");
                pkill(&disk_marker);
                sleep(Duration::from_secs(3));
            },
        );
        let _ = fs::remove_dir_all(&tmp);
        let rc = result.unwrap_or_else(|_| die("QEMU failed to launch"));
        if rc != 0 {
            die(&format!("run.main returned {rc} on boot {boot}"));
        }
        logs.insert(boot, log.clone());
        println!("guest log saved: {}", log.display());
    }

    let boot1 = read_lossy(&logs[&1]);
    let boot2 = read_lossy(&logs[&2]);
    let d1 = parse_file_lines(&boot1, "boot1_file");
    let d2 = parse_file_lines(&boot2, "boot2_pre_file");
    if kind == Kind::Cp2 {
        for required in [
            "session.enc",
            "session-key.enc",
            "guard.lock/record",
            "crypto/matrix-sdk-crypto.sqlite3",
        ] {
            if !d1.contains_key(required) {
                die(&format!("boot1 missing digest for {required}"));
            }
            if !d2.contains_key(required) {
                die(&format!("boot2 missing pre-open digest for {required}"));
            }
        }
    } else if d1.is_empty() {
        die("boot1 has no /data digests");
    }
    let keys1: Vec<&String> = d1.keys().collect();
    let keys2: Vec<&String> = d2.keys().collect();
    if keys1 != keys2 {
        die(&format!(
            "/data file set mismatch across reboot: boot1={} boot2={}",
            py_sorted_keys(&d1),
            py_sorted_keys(&d2)
        ));
    }
    for rel in d1.keys() {
        if d1[rel] != d2[rel] {
            let (a, b) = (&d1[rel], &d2[rel]);
            die(&format!(
                "/data write-back mismatch for {rel}: boot1=({}, '{}') boot2=({}, '{}')",
                a.0, a.1, b.0, b.1
            ));
        }
    }
    println!(
        "/data write-back verified: {} files identical across QEMU teardown/reboot",
        d1.len()
    );
    for rel in d1.keys() {
        println!("  {rel}: size={} sha256={}", d1[rel].0, d1[rel].1);
    }

    let get = |key: &str| {
        cfg.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let needles: Vec<(&str, String)> = match kind {
        Kind::Cp2 => {
            let unlock = root.join("build/cp2/unlock.txt");
            let passphrase = if unlock.exists() {
                read_lossy(&unlock).trim().to_string()
            } else {
                String::new()
            };
            vec![
                (
                    "cp1_canary_body",
                    "INDIGO-CP1-CANARY-BODY-7f3a9c2e-DO-NOT-LOG".into(),
                ),
                (
                    "cp2_canary_body",
                    "INDIGO-CP2-CANARY-BODY-3c8e1d7a-DO-NOT-LOG".into(),
                ),
                ("unlock_passphrase", passphrase),
                ("token_prefix", "syt_cp2_".into()),
                ("authorization_bearer", "Authorization: Bearer".into()),
                ("empty_bearer_placeholder", "Bearer ".into()),
            ]
        }
        Kind::Cp3 => vec![
            ("canary_message", get("canary_message")),
            ("password", get("password")),
            ("unlock_passphrase", get("unlock_passphrase")),
            ("token_prefix", "syt_".into()),
            ("authorization_bearer", "Authorization: Bearer".into()),
            ("bearer_word", "Bearer ".into()),
            ("matrix_org_host", "matrix.org".into()),
        ],
        _ => vec![
            ("canary_message", get("canary_message")),
            ("password", get("password")),
            ("unlock_passphrase", get("unlock_passphrase")),
            ("token_prefix", "syt_".into()),
            ("authorization_bearer", "Authorization: Bearer".into()),
            ("bearer_word", "Bearer ".into()),
            ("sas_info_string", "MATRIX_KEY_VERIFICATION".into()),
            ("sas_debug_label", "SasSession".into()),
            ("matrix_org_host", "matrix.org".into()),
        ],
    };
    for boot in [1u32, 2] {
        let path = &logs[&boot];
        let hits = scan_log(path, &needles);
        if !hits.is_empty() {
            die(&format!(
                "guest log scan FAILED for {}: hits={}",
                path.display(),
                py_list(&hits)
            ));
        }
        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        println!(
            "full guest log scan clean: {} ({size} bytes) hits=0",
            path.display()
        );
    }
    match kind {
        Kind::Cp2 => println!("indigo stage2 cp2: passed (2 boots, persistent /data write-back, 5 SIGKILL crash iterations, stale-boot guard reclaim, encrypted store/session restore)"),
        Kind::Cp3 => println!("indigo stage2 cp3: passed (2 boots, password login -> encrypted session -> restart -> whoami/token restore, same identity + Megolm session, wrong passphrase fails closed)"),
        _ => println!("indigo stage2 cp4: passed (2 boots, login -> minimal sync -> keys/query trust -> explicit-only SAS verified/mismatch -> restart -> trust + next_batch survived)"),
    }
    0
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(EXIT_FAILURE)
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn cpio_entry_bytes(name: &str, data: &[u8]) -> Vec<u8> {
        let namesize = name.len() + 1;
        let header = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0,
            0o100644,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            namesize,
            0
        );
        assert_eq!(header.len(), 110);
        let mut out = header.into_bytes();
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn synthetic_cpio(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            out.extend(cpio_entry_bytes(name, data));
        }
        out.extend(cpio_entry_bytes("TRAILER!!!", b""));
        out
    }

    #[test]
    fn parse_cli_accepts_stage_subcommands_and_legacy_run() {
        assert_eq!(parse_cli(&strings(&["probe"])), Ok((Kind::Probe, None)));
        assert_eq!(
            parse_cli(&strings(&["stage1", "/tmp/img"])),
            Ok((Kind::Stage1, Some(PathBuf::from("/tmp/img"))))
        );
        for (cmd, kind) in [
            ("stage2-cp1", Kind::Cp1),
            ("stage2-cp2", Kind::Cp2),
            ("stage2-cp3", Kind::Cp3),
            ("stage2-cp4", Kind::Cp4),
        ] {
            assert_eq!(parse_cli(&strings(&[cmd])), Ok((kind, None)));
            assert_eq!(
                parse_cli(&strings(&[cmd, "/img"])),
                Ok((kind, Some(PathBuf::from("/img"))))
            );
        }
        assert_eq!(
            parse_cli(&strings(&["run", "cp3", "/img"])),
            Ok((Kind::Cp3, Some(PathBuf::from("/img"))))
        );
        assert_eq!(
            parse_cli(&strings(&["run", "stage2-cp4"])),
            Ok((Kind::Cp4, None))
        );
        assert_eq!(
            parse_cli(&strings(&["run", "probe"])),
            Ok((Kind::Probe, None))
        );
        assert!(is_command("run"));
        assert!(is_command("probe"));
        assert!(is_command("stage2-cp2"));
        assert!(!is_command("package"));
        assert!(!is_command("stage3"));
    }

    #[test]
    fn parse_cli_rejects_missing_unknown_and_extra_arguments_with_usage_code() {
        assert_eq!(parse_cli(&[]), Err(CliError::MissingCommand));
        assert_eq!(parse_cli(&strings(&["run"])), Err(CliError::MissingCommand));
        assert_eq!(
            parse_cli(&strings(&["stage2-cp5"])),
            Err(CliError::UnknownCommand("stage2-cp5".to_string()))
        );
        assert_eq!(
            parse_cli(&strings(&["run", "cp5"])),
            Err(CliError::UnknownCommand("cp5".to_string()))
        );
        assert_eq!(
            parse_cli(&strings(&["stage1", "/a", "extra"])),
            Err(CliError::UnexpectedArgument("extra".to_string()))
        );
        assert_eq!(
            parse_cli(&strings(&["run", "probe", "/a", "extra"])),
            Err(CliError::UnexpectedArgument("extra".to_string()))
        );
        assert_eq!(CliError::MissingCommand.exit_code(), 2);
        assert_eq!(EXIT_USAGE, 2);
        assert_eq!(EXIT_FAILURE, 1);
        assert!(CliError::UnknownCommand("x".into())
            .to_string()
            .contains("unknown stage command"));
    }

    #[test]
    fn path_resolution_matches_python_runner_defaults() {
        let root = Path::new("/work/indigo");
        assert_eq!(
            violet_dir(Kind::Probe, root, Some(OsString::from("/ignored"))),
            PathBuf::from("/work/indigo/violetos")
        );
        assert_eq!(
            violet_dir(Kind::Stage1, root, None),
            PathBuf::from("/work/violetos-indigo-base")
        );
        // Python os.environ.get keeps a set-but-empty value as the empty path.
        assert_eq!(
            violet_dir(Kind::Cp2, root, Some(OsString::new())),
            PathBuf::from("")
        );
        assert_eq!(
            violet_dir(Kind::Cp4, root, Some(OsString::from("/opt/violet"))),
            PathBuf::from("/opt/violet")
        );
        let violet = Path::new("/opt/violet");
        assert_eq!(
            default_image_dir(violet),
            PathBuf::from("/opt/violet/build/sel4/qemu-aarch64")
        );
        assert_eq!(
            resolve_image_dir(violet, None),
            PathBuf::from("/opt/violet/build/sel4/qemu-aarch64")
        );
        assert_eq!(
            resolve_image_dir(violet, Some(Path::new("/tmp/img"))),
            PathBuf::from("/tmp/img")
        );
        assert_eq!(
            log_path(root, Kind::Probe, None),
            PathBuf::from("/work/indigo/probe-guest.log")
        );
        assert_eq!(
            log_path(root, Kind::Stage1, None),
            PathBuf::from("/work/indigo/stage1-guest.log")
        );
        assert_eq!(
            log_path(root, Kind::Cp1, None),
            PathBuf::from("/work/indigo/stage2-cp1-guest.log")
        );
        assert_eq!(
            log_path(root, Kind::Cp2, Some(1)),
            PathBuf::from("/work/indigo/stage2-cp2-boot1-guest.log")
        );
        assert_eq!(
            log_path(root, Kind::Cp4, Some(2)),
            PathBuf::from("/work/indigo/stage2-cp4-boot2-guest.log")
        );
        assert_eq!(
            persist_dir(root, Kind::Cp2),
            Some(PathBuf::from("/work/indigo/build/cp2/image"))
        );
        assert_eq!(
            persist_dir(root, Kind::Cp4),
            Some(PathBuf::from("/work/indigo/build/cp4/image"))
        );
        assert_eq!(persist_dir(root, Kind::Stage1), None);
        assert_eq!(
            state_dir(root, None),
            PathBuf::from("/work/indigo/build/tmp/test-homeserver")
        );
        assert_eq!(
            state_dir(root, Some(OsString::from("/state"))),
            PathBuf::from("/state")
        );
        assert_eq!(state_dir(root, Some(OsString::new())), PathBuf::from(""));
    }

    #[test]
    fn stage_specs_keep_python_retries_timeouts_markers_and_log_envs() {
        assert_eq!(Kind::Probe.spec().log_env, "INDIGO_PROBE_LOG");
        assert_eq!(Kind::Probe.spec().guest_deadline_secs, 180);
        assert_eq!(Kind::Probe.spec().retries, 1);
        assert!(!Kind::Probe.spec().two_boot);

        assert_eq!(Kind::Stage1.spec().guest_deadline_secs, 180);
        assert_eq!(Kind::Stage1.spec().retries, 1);

        assert_eq!(Kind::Cp1.spec().log_env, "INDIGO_CP1_LOG");
        assert_eq!(Kind::Cp1.spec().guest_deadline_secs, 180);
        assert_eq!(Kind::Cp1.spec().retries, 1);

        for (kind, env, marker, tag) in [
            (Kind::Cp2, "INDIGO_CP2_LOG", "etc/indigo/cp2-unlock", "cp2"),
            (
                Kind::Cp3,
                "INDIGO_CP3_LOG",
                "etc/indigo/test-config.json",
                "cp3",
            ),
            (
                Kind::Cp4,
                "INDIGO_CP4_LOG",
                "etc/indigo/test-config.json",
                "cp4",
            ),
        ] {
            let spec = kind.spec();
            assert_eq!(spec.log_env, env);
            assert_eq!(spec.marker, Some(marker));
            assert_eq!(spec.persist_dir, Some(tag));
            assert_eq!(spec.guest_deadline_secs, 480);
            assert_eq!(spec.retries, 4);
            assert!(spec.two_boot);
        }
    }

    #[test]
    fn embedded_scripts_keep_required_lines_deadlines_and_boot_substitution() {
        let probe = stage_script(Kind::Probe, 1);
        assert!(probe.starts_with("#!/usr/bin/env python3\n"));
        assert!(probe.contains("deadline = time.monotonic() + 180"));
        assert!(probe.contains(
            "indigo-probe: stage=http result=ok status=200 path=/_matrix/client/versions"
        ));
        assert!(probe.contains("indigo-probe: done exit=0"));
        assert!(probe.contains("LOG_OUT = os.environ.get(\"INDIGO_PROBE_LOG\", \"\")"));
        assert!(probe.contains(
            "until(\"indigo-probe starts\", lambda: \"indigo-probe: stage=start\" in everything()[start:], 30)"
        ));
        assert!(probe.contains("until(\"indigo-probe exits with status 0\""));
        assert!(!probe.contains("__DEADLINE__"));

        let stage1 = stage_script(Kind::Stage1, 1);
        assert!(stage1.contains("LOG_OUT = os.environ.get(\"INDIGO_STAGE1_LOG\", \"\")"));
        assert!(stage1.contains("indigo stage1 test failed:"));
        assert!(stage1.contains("deadline = time.monotonic() + 180"));
        assert!(stage1.contains("indigo-net: egress_guard_selftest blocked=14"));
        assert!(stage1.contains("everything()[-8000:]"));
        assert!(stage1.contains(
            "until(\"Open Runtime ready\", lambda: \"[open] ready\" in everything(), 120)"
        ));
        assert!(
            stage1.contains("until(\"Home shows\", lambda: \"home: shown\" in everything(), 120)")
        );
        assert!(stage1.contains("until(\"indigo-net listens on IPC\""));
        assert!(stage1.contains("until(\"indigo-core exits 0\""));
        assert!(stage1.contains("until(\"indigo-net exits 0\""));

        let cp1 = stage_script(Kind::Cp1, 1);
        assert!(cp1.contains("LOG_OUT = os.environ.get(\"INDIGO_CP1_LOG\", \"\")"));
        assert!(cp1.contains("indigo stage2 cp1 test failed:"));
        assert!(cp1.contains("deadline = time.monotonic() + 180"));
        assert!(cp1.contains("max_frame_payload=16384 max_chunk_data=16364 version=3"));

        for (kind, env, prefix, boot1_line, boot2_line) in [
            (
                Kind::Cp2,
                "INDIGO_CP2_LOG",
                "indigo stage2 cp2 test failed:",
                "indigo-core: stage2_cp2_boot1=done exit=0",
                "indigo-core: stage2_cp2_boot2=done exit=0",
            ),
            (
                Kind::Cp3,
                "INDIGO_CP3_LOG",
                "indigo stage2 cp3 test failed:",
                "indigo-core: stage2_cp3_boot1=done exit=0",
                "indigo-core: stage2_cp3_boot2=done exit=0",
            ),
            (
                Kind::Cp4,
                "INDIGO_CP4_LOG",
                "indigo stage2 cp4 test failed:",
                "indigo-core: stage2_cp4_boot1=done exit=0",
                "indigo-core: stage2_cp4_boot2=done exit=0",
            ),
        ] {
            let boot1 = stage_script(kind, 1);
            let boot2 = stage_script(kind, 2);
            assert!(boot1.contains(&format!("LOG_OUT = os.environ.get(\"{env}\", \"\")")));
            assert!(boot1.contains(prefix));
            assert!(boot1.contains("everything()[-12000:]"));
            assert!(boot1.contains("deadline = time.monotonic() + 480"));
            assert!(boot1.contains("BOOT = 1"));
            assert!(boot2.contains("BOOT = 2"));
            assert!(boot1.contains(boot1_line));
            assert!(boot2.contains(boot2_line));
            assert!(boot1.contains("until(\"indigo-core exits 0\""));
            assert!(!boot1.contains("__BOOT__"));
            assert!(!boot1.contains("__DEADLINE__"));
        }
        let cp4 = stage_script(Kind::Cp4, 1);
        assert!(cp4.contains("indigo-core: sas_verified emoji_match=true decimals_match=true explicit_confirm=true state_verified=true trust_verified=true"));
        assert!(cp4.contains("indigo-core: sas_mismatch_aborted mismatch_detected=true aborted_to_unverified=true trust_unverified=true"));
    }

    #[test]
    fn viewer_prelude_substitutes_placeholders() {
        let prelude = stage_scripts::viewer_prelude("custom fail:", "CUSTOM_LOG", 12);
        assert!(prelude.contains("LOG_OUT = os.environ.get(\"CUSTOM_LOG\", \"\")"));
        assert!(prelude.contains("print(\"custom fail:\", why"));
        assert!(prelude.contains("[-12:]"));
        assert!(!prelude.contains("__LOG_ENV__"));
        assert!(!prelude.contains("__FAIL_PREFIX__"));
        assert!(!prelude.contains("__TAIL__"));
    }

    #[test]
    fn viewer_generation_inserts_viewer_and_computes_icons_and_scroll() {
        let script = "#!/usr/bin/env python3\nimport os\nvalue = 1\n";
        let (text, icons, limit) = viewer(script, &synthetic_cpio(&[]));
        assert_eq!(icons, "{\"suggest-community\": [190, 246]}");
        assert_eq!(limit, "0");
        let prefix = "#!/usr/bin/env python3\nimport os\n";
        assert!(text.starts_with(prefix));
        assert!(text.contains("import json as _json, os as _os"));
        assert!(text.ends_with("value = 1\n"));
        assert_eq!(
            &text[prefix.len()..prefix.len() + stage_scripts::VIEWER.len()],
            stage_scripts::VIEWER
        );

        let cpio = synthetic_cpio(&[
            (
                "apps/.home",
                b"music\tMusic\nindigo-probe\tIndigo Probe\nagent\tAgent\nchess\tChess\nnotes\tNotes\n",
            ),
            ("apps/.manifests", b"@indigo-probe\n@chess\n"),
        ]);
        let names = home_apps(&cpio);
        assert_eq!(
            names,
            strings(&["music", "notes", "indigo-probe", "suggest-community"])
        );
        let (_, icons, limit) = viewer(script, &cpio);
        assert_eq!(
            icons,
            "{\"music\": [190, 246], \"notes\": [530, 246], \"indigo-probe\": [190, 586], \"suggest-community\": [530, 586]}"
        );
        assert_eq!(limit, "0");
        assert_eq!(icon(0), (190, 246));
        assert_eq!(icon(1), (530, 246));
        assert_eq!(icon(2), (190, 586));
    }

    #[test]
    fn cpio_parser_handles_sizes_manifests_and_home_grid_filtering() {
        let cpio = synthetic_cpio(&[
            ("apps/indigo-core", b"0123456789"),
            ("apps/indigo-net", b""),
            ("apps/indigo-core", b"0123456789ab"),
            (
                "apps/.home",
                b"music\tMusic\nlocomo\tLocomo\nstore\tStore\nviolet-repos\tRepos\nc64\tC64\n",
            ),
            ("apps/.manifests", b"@c64\n@store\n"),
            ("etc/indigo/cp2-unlock", b""),
        ]);
        assert_eq!(cpio_file_size(&cpio, "apps/indigo-core"), 12);
        assert_eq!(cpio_file_size(&cpio, "apps/indigo-net"), 0);
        assert_eq!(cpio_file_size(&cpio, "apps/missing"), -1);
        assert_eq!(cpio_file_size(&cpio, "etc/indigo/cp2-unlock"), 0);
        assert_eq!(cpio_file(&cpio, "apps/indigo-core"), "0123456789");
        assert_eq!(cpio_file(&cpio, "apps/missing"), "");
        assert_eq!(
            titled(&cpio),
            strings(&["music", "locomo", "store", "violet-repos", "c64"])
        );
        assert_eq!(manifests(&cpio), strings(&["c64", "store"]));
        // music displaces locomo, store displaces violet-repos, and built-in
        // c64 (not in ON_HOME) is hidden; suggest-community is always last.
        assert_eq!(
            home_apps(&cpio),
            strings(&["music", "store", "suggest-community"])
        );
        assert!(contains(&cpio, b"@c64\n"));
        assert!(!contains(&cpio, b"apps/missing"));
    }

    #[test]
    fn harness_command_arguments_and_environment_are_explicit() {
        let shim = Path::new("/tmp/shim.py");
        let violet = Path::new("/opt/violet");
        let image = Path::new("/tmp/image");
        let viewer_path = Path::new("/tmp/input.py");
        assert_eq!(
            harness_args(
                shim,
                violet,
                image,
                viewer_path,
                Some(Path::new("/tmp/status.txt"))
            ),
            vec![
                OsString::from("/tmp/shim.py"),
                OsString::from("/opt/violet"),
                OsString::from("/tmp/image"),
                OsString::from("/tmp/input.py"),
                OsString::from("/tmp/status.txt"),
            ]
        );
        assert_eq!(
            harness_args(shim, violet, image, viewer_path, None)[4],
            OsString::new()
        );
        let envs = stage_env(
            "INDIGO_CP3_LOG",
            Path::new("/work/stage2-cp3-boot1-guest.log"),
            "{\"music\": [190, 246]}",
            "0",
            Some("indigo-hs.test=127.0.0.1:8448"),
        );
        assert_eq!(
            envs,
            vec![
                ("VIOLET_ARCH".to_string(), "aarch64".to_string()),
                (
                    "INDIGO_CP3_LOG".to_string(),
                    "/work/stage2-cp3-boot1-guest.log".to_string()
                ),
                (
                    "HOME_ICONS".to_string(),
                    "{\"music\": [190, 246]}".to_string()
                ),
                ("HOME_SCROLL_LIMIT".to_string(), "0".to_string()),
                (
                    "VIOLET_NET_HOSTS".to_string(),
                    "indigo-hs.test=127.0.0.1:8448".to_string()
                ),
            ]
        );
        let one_boot_envs = stage_env("INDIGO_STAGE1_LOG", Path::new("/l"), "{}", "0", None);
        assert_eq!(one_boot_envs.len(), 4);
        assert_eq!(
            pkill_args("/work/build/cp2/image/stopwatch.disk"),
            ["-f", "/work/build/cp2/image/stopwatch.disk"]
        );
    }

    #[test]
    fn retry_and_exit_code_handling_matches_guest_run_viewer() {
        let mut attempts = Vec::new();
        let mut retried = Vec::new();
        let result = run_with_retries(
            4,
            |attempt| {
                attempts.push(attempt);
                if attempt < 2 {
                    Outcome::Exception(format!("launch failed {attempt}"))
                } else {
                    Outcome::Code(0)
                }
            },
            |attempt, msg| retried.push((attempt, msg.to_string())),
        );
        assert_eq!(result, Ok(0));
        assert_eq!(attempts, vec![0, 1, 2]);
        assert_eq!(
            retried,
            vec![
                (1, "launch failed 0".to_string()),
                (2, "launch failed 1".to_string())
            ]
        );

        // Nonzero viewer return codes are returned immediately, never retried.
        let mut calls = 0;
        let result = run_with_retries(
            4,
            |_| {
                calls += 1;
                Outcome::Code(42)
            },
            |_, _| panic!("nonzero exit must not be retried"),
        );
        assert_eq!(result, Ok(42));
        assert_eq!(calls, 1);

        // Exhausted retries fail with the last launch error after 4 attempts.
        let mut calls = 0;
        let mut retried = 0;
        let result = run_with_retries(
            4,
            |_| {
                calls += 1;
                Outcome::Exception("QEMU launch error".to_string())
            },
            |_, _| retried += 1,
        );
        assert_eq!(result, Err("QEMU launch error".to_string()));
        assert_eq!(calls, 4);
        assert_eq!(retried, 4);

        assert_eq!(Outcome::Code(0).exit_code(), 0);
        assert_eq!(Outcome::Code(42).exit_code(), 42);
        assert_eq!(
            Outcome::Exception("boom".to_string()).exit_code(),
            EXIT_FAILURE
        );
    }

    #[test]
    fn output_parsing_extracts_boot_digests_and_ignores_malformed_lines() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let text = format!(
            "noise\n\
             indigo-core: boot1_file rel=session.enc size=1109 sha256={sha_a}\n\
             indigo-core: boot1_file rel=session.enc size=1110 sha256={sha_b}\n\
             indigo-core: boot1_file rel=crypto/matrix-sdk-crypto.sqlite3 size=4096 sha256={sha_c}\n\
             indigo-core: boot2_pre_file rel=session.enc size=1109 sha256={sha_a}\n\
             indigo-core: boot1_file rel=bad-size size=x sha256={sha_a}\n\
             indigo-core: boot1_file rel=short-hash size=1 sha256=abc\n\
             indigo-core: boot1_file rel=long-hash size=1 sha256={sha_a}0\n"
        );
        let boot1 = parse_file_lines(&text, "boot1_file");
        assert_eq!(boot1.len(), 3);
        assert_eq!(boot1["session.enc"], (1110, sha_b.clone()));
        assert_eq!(boot1["crypto/matrix-sdk-crypto.sqlite3"], (4096, sha_c));
        assert_eq!(boot1["long-hash"], (1, sha_a.clone()));
        let boot2 = parse_file_lines(&text, "boot2_pre_file");
        assert_eq!(boot2.len(), 1);
        assert_eq!(boot2["session.enc"], (1109, sha_a));
        assert_eq!(
            py_sorted_keys(&boot1),
            "['crypto/matrix-sdk-crypto.sqlite3', 'long-hash', 'session.enc']"
        );
        assert!(parse_file_lines("", "boot1_file").is_empty());
    }

    #[test]
    fn temp_dir_has_exact_0700_mode() {
        let dir = temp_dir();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let _ = fs::remove_dir_all(&dir);
        assert!(!dir.exists());
    }

    #[test]
    fn output_parsing_secret_scan_returns_only_labels() {
        let needles = vec![
            ("canary_message", "INDIGO-CANARY-BODY".to_string()),
            ("password", String::new()),
            ("token_prefix", "syt_".to_string()),
            ("unrelated", "not-present".to_string()),
        ];
        let hits = scan_text("lead INDIGO-CANARY-BODY and syt_cp3_token tail", &needles);
        assert_eq!(hits, strings(&["canary_message", "token_prefix"]));
        assert!(scan_text("clean log", &needles).is_empty());
        // Labels are returned, never the matched secret text.
        assert!(!hits.iter().any(|label| label.contains("CANARY")));
    }
}

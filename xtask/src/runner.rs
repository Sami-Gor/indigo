//! QEMU guest runners, ported from run_probe.py, run_stage1.py and
//! run_stage2_cp{1,2,3,4}.py. The originals stay in place.
//!
//! The host-side logic is Rust: argument handling, image and initfs checks,
//! VioletOS home_grid tile ordering and icon geometry, viewer generation,
//! persistent-disk setup, retries, and the post-boot log comparisons and
//! secret scans.
//!
//! Two pieces stay Python because they are Python by construction:
//! - VioletOS's own QEMU harness (tools/run.py and its helpers) is a Python
//!   module whose run.main() is called in-process, with run.IMAGES patched.
//!   It is driven unchanged through a small Python shim.
//! - The viewer the harness executes is a Python script. Its source is taken
//!   verbatim from the original run_*.py files, which stay in the repo, and
//!   VioletOS's VIEWER helper text is reproduced here.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use serde_json::Value;

#[derive(Clone, Copy, PartialEq)]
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
            "cp1" => Kind::Cp1,
            "cp2" => Kind::Cp2,
            "cp3" => Kind::Cp3,
            "cp4" => Kind::Cp4,
            _ => return None,
        })
    }
    fn source(self) -> &'static str {
        match self {
            Kind::Probe => "run_probe.py",
            Kind::Stage1 => "run_stage1.py",
            Kind::Cp1 => "run_stage2_cp1.py",
            Kind::Cp2 => "run_stage2_cp2.py",
            Kind::Cp3 => "run_stage2_cp3.py",
            Kind::Cp4 => "run_stage2_cp4.py",
        }
    }
    fn two_boot(self) -> bool {
        matches!(self, Kind::Cp2 | Kind::Cp3 | Kind::Cp4)
    }
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(1)
}

/// VioletOS targets/qemu/home_grid.py VIEWER, verbatim.
const VIEWER: &str = r####"
import json as _json, os as _os
HOME_ICONS = _json.loads(_os.environ.get("HOME_ICONS", "{}"))
def home_shown():
    """How many times Home has come to the front (it logs each time)."""
    return everything().count("home: shown") + everything().count("home: ready")
def leave_to_home(press=lambda: tap(100, 113), timeout=10):
    """Do `press` (an app's ‹ Home button by default) and wait for Home."""
    n = home_shown()
    press()
    until("back on Home", lambda: home_shown() > n, timeout)
HOME_SCROLL_LIMIT = int(_os.environ.get("HOME_SCROLL_LIMIT", "0"))
_home_scroll = 0
def _drag(y0, y1, settle=0.15):
    import time as _t
    x = 360
    pkt = lambda yy: bytes([9, x >> 4, yy >> 4, ((x & 15) << 4) | (yy & 15), 1, 1])
    for k in range(7):
        _os.write(1, pkt(y0 + (y1 - y0) * k // 6))
        _t.sleep(.03)
    # A cold 32-bit app warmup can stall input for several hundred ms.
    # Keep the finger still across multiple polls before releasing.
    for _ in range(4):
        _t.sleep(.085)
        _os.write(1, pkt(y1))
    _t.sleep(settle)
    _os.write(1, bytes(6))
    _t.sleep(.03)
_settings_at_bottom = False
def settings_open(label):
    global _settings_at_bottom
    import time as _t
    # Geometry of the Faceplate Settings root page, in scanout pixels (ROW_MD = 112, GAP = 48, max_scroll = 1088).
    centers = {"Wi-Fi": 400, "Bluetooth": 512, "Applications": 1008,
               "Phone Link": 1888, "Passcode": 2048, "Date & Time": 2160, "Updates": 2320}
    y = centers[label]
    if y >= 1450:
        if not _settings_at_bottom:
            _drag(1200, 646)
            _drag(1200, 646)
            _t.sleep(0.15)
            _settings_at_bottom = True
        y -= 1068
    elif _settings_at_bottom:
        _drag(450, 1004)
        _drag(450, 1004)
        _t.sleep(0.15)
        _settings_at_bottom = False
    tap(360, y)
_home_opened_app = False
_home_shown_seen = 0
def cancel_home_open():
    """Clear the pending app-open flag when a tile tap did not leave Home."""
    global _home_opened_app
    _home_opened_app = False


def open_icon(name):
    global _home_scroll, _home_opened_app, _home_shown_seen
    if name == "agent":
        import time as _t
        open_icon("settings")
        _t.sleep(1.5)
        tap(360, 936)
        _t.sleep(.6)
        tap(360, 1200)
        return
    if name not in HOME_ICONS:
        fail(f"{name} is not on Home")
    if _home_opened_app:
        # Home preserves its scroll offset when an app closes.
        import time as _t
        until("Home back in front", lambda: home_shown() > _home_shown_seen, 15)
        _t.sleep(.05)
        _home_opened_app = False
    x, y = HOME_ICONS[name]
    # Setup::needed_for returns Ready in QEMU. Stay within the grid's
    # own scroll range even when an optional agent key adds more room.
    wanted = min(HOME_SCROLL_LIMIT, max(0, y - 800))
    # Home's Scroller::moved absorbs gesture::SLOP (10 logical = 20 output px) before scrolling.
    SLOP_PX = 20
    while abs(wanted - _home_scroll) >= 20:
        step = max(-480, min(480, wanted - _home_scroll))
        if step > 0:
            _drag(900, 900 - (step + SLOP_PX))
        else:
            _drag(400, 400 + (-step + SLOP_PX))
        _home_scroll += step
    _home_shown_seen = home_shown()
    _home_opened_app = True
    tap(x, y - _home_scroll)
"####;

// ---------------------------------------------------------------- cpio / home grid

fn cpio_file(cpio: &[u8], target: &str) -> String {
    let mut at = 0usize;
    let hex = |b: &[u8]| -> usize { usize::from_str_radix(std::str::from_utf8(b).unwrap_or("0").trim(), 16).unwrap_or(0) };
    while cpio.len() >= at + 6 && &cpio[at..at + 6] == b"070701" {
        if cpio.len() < at + 110 {
            break;
        }
        let size = hex(&cpio[at + 54..at + 62]);
        let namesize = hex(&cpio[at + 94..at + 102]);
        let nend = (at + 110 + namesize).min(cpio.len());
        let nstart = at + 110;
        let name_bytes = if nend > nstart { &cpio[nstart..nend.saturating_sub(1)] } else { &[][..] };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let data = (at + 110 + namesize + 3) & !3;
        if name == "TRAILER!!!" {
            break;
        }
        if name == target {
            let end = (data + size).min(cpio.len());
            return String::from_utf8_lossy(&cpio[data.min(cpio.len())..end]).into_owned();
        }
        at = (data + size + 3) & !3;
    }
    String::new()
}

const ORDER: &[&str] = &[
    "indigo-net", "indigo-core", "ipc-net", "ipc-crypto", "ipc-eavesdrop", "ipc-other", "ipc-rogue", "music", "locomo", "recorder", "calculator", "compass", "notes", "maps",
    "arcade", "chess", "meld", "health", "pixels", "violet-repos", "store", "settings", "community", "ladybird", "missions",
];

const ON_HOME: &[&str] = &[
    "music", "locomo", "recorder", "calculator", "compass", "notes", "faceplate-notes", "maps", "arcade", "health", "pixels", "store", "violet-repos", "settings", "missions",
    "abi64", "sounds", "ipc-net", "ipc-crypto", "ipc-eavesdrop", "ipc-other", "ipc-rogue", "indigo-core", "indigo-net",
];

const GAMES: &[&str] = &["chess", "meld", "hypernova", "moonlander", "orbit", "stack", "bastion", "skybreak", "violetcity"];

fn titled(cpio: &[u8]) -> Vec<String> {
    let text = cpio_file(cpio, "apps/.home");
    let mut out = Vec::new();
    for l in text.lines() {
        if l.contains('\t') {
            let (name, _) = l.split_once('\t').unwrap();
            out.push(name.trim().to_string());
        }
    }
    out
}

fn manifests(cpio: &[u8]) -> Vec<String> {
    let text = cpio_file(cpio, "apps/.manifests");
    let mut out = Vec::new();
    for l in text.lines() {
        if l.starts_with('@') {
            let n = l.strip_prefix('@').unwrap_or(l).trim();
            if !n.is_empty() && !out.iter().any(|x| x == n) {
                out.push(n.to_string());
            }
        }
    }
    out
}

/// home_grid.apps(cpio) for the phone (studio=False).
fn home_apps(cpio: &[u8]) -> Vec<String> {
    let mut listed: Vec<String> = Vec::new();
    for n in titled(cpio) {
        let n = n.trim().to_string();
        if n.is_empty() || n == "home" || n == "agent" || n == "bitchat" || listed.contains(&n) {
            continue;
        }
        listed.push(n);
    }
    if listed.iter().any(|n| n == "music") {
        listed.retain(|n| n != "locomo");
    }
    if listed.iter().any(|n| n == "store") {
        listed.retain(|n| n != "violet-repos");
    }
    let mut ui: Vec<String> = ORDER.iter().filter(|n| listed.iter().any(|l| l == **n)).map(|n| n.to_string()).collect();
    for n in &listed {
        if !ORDER.contains(&n.as_str()) {
            ui.push(n.clone());
        }
    }
    let mut image = manifests(cpio);
    image.push("community".into());
    let mut visible: Vec<String> = ui
        .into_iter()
        .filter(|n| !GAMES.contains(&n.as_str()) && (!image.contains(n) || ON_HOME.contains(&n.as_str())))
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
    (LEFT + x * STEP + (w * STEP - SEAM) / 2, TOP + y * STEP + (h * STEP - SEAM) / 2)
}

fn max_scroll(names: &[String]) -> i64 {
    let rows = (0..names.len()).map(|i| (i as i64 / 2) * 2 + 2).max().unwrap_or(0);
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
            .map(|(i, n)| {
                let (x, y) = icon(i);
                format!("{}: [{x}, {y}]", serde_json::to_string(n).unwrap_or_default())
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let limit = max_scroll(&names).to_string();
    let lines: Vec<&str> = script.split_inclusive('\n').collect();
    let at = lines.iter().rposition(|l| l.starts_with("import ")).map(|i| i + 1).unwrap_or(0);
    let mut out = String::new();
    out.push_str(&lines[..at].concat());
    out.push_str(VIEWER);
    out.push_str(&lines[at..].concat());
    (out, icons, limit)
}

// ---------------------------------------------------------------- embedded viewer sources

fn raw_literal_after(src: &str, marker: &str) -> Option<String> {
    let start = src.find(marker)? + marker.len();
    let rest = &src[start..];
    let end = rest.find("\"\"\"")?;
    Some(rest[..end].to_string())
}

fn script_source(root: &Path, kind: Kind, boot: Option<u32>) -> String {
    let path = root.join(kind.source());
    let src = fs::read_to_string(&path).unwrap_or_else(|e| die(&format!("xtask: cannot read {}: {e}", path.display())));
    if kind.two_boot() {
        let common = raw_literal_after(&src, "\nCOMMON = r\"\"\"").unwrap_or_else(|| die("xtask: COMMON script not found"));
        let boot_part = raw_literal_after(&src, "\nBOOT_SCRIPT = COMMON + r\"\"\"").unwrap_or_else(|| die("xtask: BOOT_SCRIPT not found"));
        format!("{common}{boot_part}").replace("__BOOT__", &boot.unwrap_or(1).to_string())
    } else {
        raw_literal_after(&src, "\nSCRIPT = r\"\"\"").unwrap_or_else(|| die("xtask: SCRIPT not found"))
    }
}

// ---------------------------------------------------------------- helpers

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn py_list(names: &[String]) -> String {
    format!("[{}]", names.iter().map(|n| format!("'{n}'")).collect::<Vec<_>>().join(", "))
}

fn read_lossy(p: &Path) -> String {
    String::from_utf8_lossy(&fs::read(p).unwrap_or_default()).into_owned()
}

/// Python Path.resolve() (non-strict).
fn resolve(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut cur = abs.clone();
    let mut tail = Vec::new();
    while !cur.exists() {
        match (cur.file_name().map(|s| s.to_os_string()), cur.parent().map(|s| s.to_path_buf())) {
            (Some(n), Some(par)) => {
                tail.push(n);
                cur = par;
            }
            _ => break,
        }
    }
    let mut out = fs::canonicalize(&cur).unwrap_or(cur);
    for n in tail.iter().rev() {
        out.push(n);
    }
    out
}

fn env_or(name: &str, default: PathBuf) -> PathBuf {
    match std::env::var_os(name) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => default,
    }
}

fn remove_if_present(p: &Path) {
    let is_link = fs::symlink_metadata(p).map(|m| m.file_type().is_symlink()).unwrap_or(false);
    if is_link || p.exists() {
        let _ = fs::remove_file(p);
    }
}

fn pkill(marker: &str) {
    let _ = Command::new("pkill").arg("-f").arg(marker).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

fn rand_hex() -> String {
    use std::io::Read;
    let mut b = [0u8; 8];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Private temporary directory, removed by the caller.
fn temp_dir() -> PathBuf {
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let p = base.join(format!("indigo-runner-{}", rand_hex()));
        if fs::create_dir(&p).is_ok() {
            return p;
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
except Exception as exc:
    if status:
        with open(status, "w") as f:
            f.write("EXC:" + str(exc))
    sys.exit(98)
sys.exit(rc if isinstance(rc, int) else 0)
"#;

enum Outcome {
    Code(i32),
    Exception(String),
}

fn call_harness(violet: &Path, image: &Path, viewer: &Path, shim: &Path, catch: bool) -> Outcome {
    let status_path = viewer.with_file_name("shim-status.txt");
    let _ = fs::remove_file(&status_path);
    let st = Command::new("python3")
        .arg(shim)
        .arg(violet)
        .arg(image)
        .arg(viewer)
        .arg(if catch { status_path.as_os_str() } else { std::ffi::OsStr::new("") })
        .status();
    let code = match st {
        Ok(s) => s.code().unwrap_or(-1),
        Err(e) => die(&format!("xtask: cannot run python3: {e}")),
    };
    if code == 98 {
        let msg = fs::read_to_string(&status_path).unwrap_or_default();
        return Outcome::Exception(msg.strip_prefix("EXC:").unwrap_or(&msg).to_string());
    }
    Outcome::Code(code)
}

// ---------------------------------------------------------------- log parsing

/// re.finditer of indigo-core: <prefix> rel=(\S+) size=(\d+) sha256=([0-9a-f]{64})
fn parse_file_lines(text: &str, prefix: &str) -> BTreeMap<String, (u64, String)> {
    let mut out = BTreeMap::new();
    let head = format!("indigo-core: {prefix} rel=");
    let mut from = 0;
    while let Some(p) = text[from..].find(&head) {
        let s = from + p + head.len();
        from = s;
        let rest = &text[s..];
        let rel_len = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        if rel_len == 0 {
            continue;
        }
        let rel = &rest[..rel_len];
        let Some(after) = rest[rel_len..].strip_prefix(" size=") else { continue };
        let dlen = after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len());
        if dlen == 0 {
            continue;
        }
        let size: u64 = after[..dlen].parse().unwrap_or(0);
        let Some(h) = after[dlen..].strip_prefix(" sha256=") else { continue };
        if h.len() < 64 || !h[..64].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            continue;
        }
        out.insert(rel.to_string(), (size, h[..64].to_string()));
    }
    out
}

fn scan_log(path: &Path, needles: &[(&str, String)]) -> Vec<String> {
    let text = read_lossy(path);
    needles.iter().filter(|(_, n)| !n.is_empty() && text.contains(n.as_str())).map(|(l, _)| l.to_string()).collect()
}

fn py_sorted_keys(m: &BTreeMap<String, (u64, String)>) -> String {
    py_list(&m.keys().cloned().collect::<Vec<_>>())
}

// ---------------------------------------------------------------- main

pub fn run(args: &[String]) {
    let usage = "usage: cargo xtask run <probe|stage1|cp1|cp2|cp3|cp4> [image-dir]";
    let Some(kind) = args.first().and_then(|s| Kind::parse(s)) else {
        eprintln!("{usage}");
        exit(2)
    };
    if args.len() > 2 {
        eprintln!("{usage}");
        exit(2)
    }
    let root = resolve(&crate::repo_root());
    let violet = if kind == Kind::Probe {
        root.join("violetos")
    } else {
        env_or("VIOLETOS_DIR", root.parent().unwrap_or(Path::new("/")).join("violetos-indigo-base"))
    };
    // Module import happens before anything else in the Python scripts.
    if !violet.join("targets/qemu/home_grid.py").is_file() {
        die("ModuleNotFoundError: No module named 'home_grid'");
    }
    let image_default = violet.join("build/sel4/qemu-aarch64");
    let image_arg = args.get(1).map(PathBuf::from).unwrap_or(image_default);
    if !image_arg.join("qemu64.json").exists() {
        die(&format!("missing AArch64 image at {}", image_arg.display()));
    }
    let cpio = fs::read(image_arg.join("initfs.cpio")).unwrap_or_else(|e| die(&format!("xtask: cannot read initfs.cpio: {e}")));

    let names = home_apps(&cpio);
    if kind == Kind::Probe {
        if !contains(&cpio, b"apps/indigo-probe") {
            die("initfs.cpio has no apps/indigo-probe; build the probe image first");
        }
        if !contains(&cpio, b"@indigo-probe\n") {
            die("initfs.cpio has no @indigo-probe manifest; the app would be denied net");
        }
        if !names.iter().any(|n| n == "indigo-probe") {
            die(&format!("Home grid does not list indigo-probe: {}", py_list(&names)));
        }
    } else {
        let stage = match kind {
            Kind::Stage1 => "Stage 1",
            Kind::Cp1 => "Stage 2 CP1",
            Kind::Cp2 => "CP2",
            Kind::Cp3 => "CP3",
            _ => "CP4",
        };
        for probe in ["indigo-core", "indigo-net"] {
            if !contains(&cpio, format!("apps/{probe}").as_bytes()) {
                die(&format!("initfs.cpio has no apps/{probe}; build the {stage} image first"));
            }
            if !contains(&cpio, format!("@{probe}\n").as_bytes()) {
                die(&format!("initfs.cpio has no @{probe} manifest; mutual IPC grant missing"));
            }
        }
        match kind {
            Kind::Cp2 => {
                if !contains(&cpio, b"etc/indigo/cp2-unlock") {
                    die("initfs.cpio has no etc/indigo/cp2-unlock; package the CP2 image first");
                }
            }
            Kind::Cp3 | Kind::Cp4 if !contains(&cpio, b"etc/indigo/test-config.json") => {
                die(&format!("initfs.cpio has no etc/indigo/test-config.json; package the {} image first", if kind == Kind::Cp3 { "CP3" } else { "CP4" }));
            }
            _ => {}
        }
        for probe in ["indigo-core", "indigo-net"] {
            if !names.iter().any(|n| n == probe) {
                die(&format!("Home grid does not list {probe}: {}", py_list(&names)));
            }
        }
    }

    let shim_dir = temp_dir();
    let shim = shim_dir.join("harness_shim.py");
    fs::write(&shim, SHIM).unwrap_or_else(|e| die(&format!("xtask: cannot write shim: {e}")));

    if kind.two_boot() {
        two_boot(&root, &violet, kind, &image_arg, &cpio, &shim)
    } else {
        one_boot(&root, &violet, kind, &image_arg, &cpio, &shim)
    }
}

fn write_viewer(dir: &Path, script: &str, cpio: &[u8]) -> PathBuf {
    let (text, icons, limit) = viewer(script, cpio);
    std::env::set_var("HOME_ICONS", icons);
    std::env::set_var("HOME_SCROLL_LIMIT", limit);
    let v = dir.join("input.py");
    fs::write(&v, text).unwrap_or_else(|e| die(&format!("xtask: cannot write viewer: {e}")));
    let _ = fs::set_permissions(&v, fs::Permissions::from_mode(0o755));
    v
}

fn one_boot(root: &Path, violet: &Path, kind: Kind, image_arg: &Path, cpio: &[u8], shim: &Path) -> ! {
    let tmp = temp_dir();
    let image = tmp.join("image");
    fs::create_dir(&image).unwrap_or_else(|e| die(&format!("xtask: {e}")));
    for name in ["qemu64.bin", "qemu64.json", "initfs.cpio"] {
        let _ = std::os::unix::fs::symlink(resolve(&image_arg.join(name)), image.join(name));
    }
    std::env::set_var("VIOLET_ARCH", "aarch64");
    let (env, log) = match kind {
        Kind::Probe => ("INDIGO_PROBE_LOG", "probe-guest.log"),
        Kind::Stage1 => ("INDIGO_STAGE1_LOG", "stage1-guest.log"),
        _ => ("INDIGO_CP1_LOG", "stage2-cp1-guest.log"),
    };
    std::env::set_var(env, root.join(log));
    let script = script_source(root, kind, None);
    let v = write_viewer(&tmp, &script, cpio);
    let rc = match call_harness(violet, &image, &v, shim, false) {
        Outcome::Code(c) => c,
        Outcome::Exception(_) => 1,
    };
    let _ = fs::remove_dir_all(&tmp);
    if rc != 0 {
        die(&format!("run.main returned {rc}"));
    }
    println!("guest log verified: {}", root.join(log).display());
    exit(0)
}

fn two_boot(root: &Path, violet: &Path, kind: Kind, image_arg: &Path, cpio: &[u8], shim: &Path) -> ! {
    let tag = match kind {
        Kind::Cp2 => "cp2",
        Kind::Cp3 => "cp3",
        _ => "cp4",
    };
    let mut cfg = Value::Null;
    if matches!(kind, Kind::Cp3 | Kind::Cp4) {
        let state = env_or("TEST_HOMESERVER_STATE", root.join("build/tmp/test-homeserver"));
        let mapping = state.join("mapping.json");
        let config_path = state.join("test-config.json");
        if !mapping.exists() || !config_path.exists() {
            die(&format!(
                "missing test homeserver state under {}; run scripts/test-homeserver-start.sh and scripts/test-homeserver-test-config.py",
                state.display()
            ));
        }
        std::env::set_var("VIOLET_NET_HOSTS", read_lossy(&mapping).trim());
        cfg = serde_json::from_str(&read_lossy(&config_path)).unwrap_or_else(|e| die(&format!("json error: {e}")));
    }
    let persist = root.join("build").join(tag).join("image");
    let _ = fs::create_dir_all(&persist);
    for name in ["qemu64.bin", "qemu64.json", "initfs.cpio"] {
        let link = persist.join(name);
        remove_if_present(&link);
        let _ = std::os::unix::fs::symlink(resolve(&image_arg.join(name)), &link);
    }
    // Fresh disk for boot 1; the same disk file is reused for boot 2.
    for name in ["stopwatch.disk", "stopwatch.disk.rootkey", "stopwatch.disk.packages"] {
        let p = persist.join(name);
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }

    let mut logs: BTreeMap<u32, PathBuf> = BTreeMap::new();
    for boot in [1u32, 2] {
        let tmp = temp_dir();
        std::env::set_var("VIOLET_ARCH", "aarch64");
        let log_path = root.join(format!("stage2-{tag}-boot{boot}-guest.log"));
        if log_path.exists() {
            let _ = fs::remove_file(&log_path);
        }
        std::env::set_var(format!("INDIGO_{}_LOG", tag.to_uppercase()), &log_path);
        let script = script_source(root, kind, Some(boot));
        let v = write_viewer(&tmp, &script, cpio);
        let disk_marker = persist.join("stopwatch.disk").to_string_lossy().into_owned();
        pkill(&disk_marker);
        sleep(Duration::from_secs(1));
        let mut rc: Option<i32> = None;
        for attempt in 0..4 {
            match call_harness(violet, &persist, &v, shim, true) {
                Outcome::Code(c) => {
                    rc = Some(c);
                    break;
                }
                Outcome::Exception(e) => {
                    eprintln!("transient QEMU launch error on boot {boot} (attempt {}): {e}", attempt + 1);
                    pkill(&disk_marker);
                    sleep(Duration::from_secs(3));
                }
            }
        }
        let _ = fs::remove_dir_all(&tmp);
        let Some(rc) = rc else { die(&format!("QEMU failed to launch on boot {boot}")) };
        if rc != 0 {
            die(&format!("run.main returned {rc} on boot {boot}"));
        }
        logs.insert(boot, log_path.clone());
        println!("guest log saved: {}", log_path.display());
    }

    let boot1 = read_lossy(&logs[&1]);
    let boot2 = read_lossy(&logs[&2]);
    let d1 = parse_file_lines(&boot1, "boot1_file");
    let d2 = parse_file_lines(&boot2, "boot2_pre_file");
    if kind == Kind::Cp2 {
        for required in ["session.enc", "session-key.enc", "guard.lock/record", "crypto/matrix-sdk-crypto.sqlite3"] {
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
    let k1: Vec<&String> = d1.keys().collect();
    let k2: Vec<&String> = d2.keys().collect();
    if k1 != k2 {
        die(&format!("/data file set mismatch across reboot: boot1={} boot2={}", py_sorted_keys(&d1), py_sorted_keys(&d2)));
    }
    for rel in d1.keys() {
        if d1[rel] != d2[rel] {
            let (a, b) = (&d1[rel], &d2[rel]);
            die(&format!("/data write-back mismatch for {rel}: boot1=({}, '{}') boot2=({}, '{}')", a.0, a.1, b.0, b.1));
        }
    }
    println!("/data write-back verified: {} files identical across QEMU teardown/reboot", d1.len());
    for rel in d1.keys() {
        println!("  {rel}: size={} sha256={}", d1[rel].0, d1[rel].1);
    }

    let get = |k: &str| cfg.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let needles: Vec<(&str, String)> = match kind {
        Kind::Cp2 => {
            let unlock = root.join("build/cp2/unlock.txt");
            let passphrase = if unlock.exists() { read_lossy(&unlock).trim().to_string() } else { String::new() };
            vec![
                ("cp1_canary_body", "INDIGO-CP1-CANARY-BODY-7f3a9c2e-DO-NOT-LOG".into()),
                ("cp2_canary_body", "INDIGO-CP2-CANARY-BODY-3c8e1d7a-DO-NOT-LOG".into()),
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
        let hits = scan_log(&logs[&boot], &needles);
        if !hits.is_empty() {
            die(&format!("guest log scan FAILED for {}: hits={}", logs[&boot].display(), py_list(&hits)));
        }
        let size = fs::metadata(&logs[&boot]).map(|m| m.len()).unwrap_or(0);
        println!("full guest log scan clean: {} ({size} bytes) hits=0", logs[&boot].display());
    }
    match kind {
        Kind::Cp2 => println!("indigo stage2 cp2: passed (2 boots, persistent /data write-back, 5 SIGKILL crash iterations, stale-boot guard reclaim, encrypted store/session restore)"),
        Kind::Cp3 => println!("indigo stage2 cp3: passed (2 boots, password login -> encrypted session -> restart -> whoami/token restore, same identity + Megolm session, wrong passphrase fails closed)"),
        _ => println!("indigo stage2 cp4: passed (2 boots, login -> minimal sync -> keys/query trust -> explicit-only SAS verified/mismatch -> restart -> trust + next_batch survived)"),
    }
    exit(0)
}

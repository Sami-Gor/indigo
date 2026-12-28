//! Live-IPC end-to-end emulator journey (`cargo xtask live-ipc-e2e`), ported
//! from the retired `tools/run_live_ipc_e2e.py`.
//!
//! The guest viewer script (embedded verbatim in `live_ipc_scripts.rs`) runs
//! through VioletOS's Python QEMU harness; all host-side orchestration,
//! provenance verification, marker checking and summaries are Rust.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::e2e;
use crate::live_ipc_scripts;

const USAGE: &str = "usage: cargo xtask live-ipc-e2e [-h] [--image IMAGE] [--json JSON] [--md MD] [--logs-dir LOGS_DIR] [--headless] [--no-build]";

const HELP: &str = "Live-IPC end-to-end emulator journey (VioletOS AArch64 QEMU).\n\nProves the live UI IPC path across two separate VioletOS processes in the\nAArch64 QEMU emulator (L1..L5).";

const PHASES: [(&str, &str); 5] = [
    ("L1", "core starts + publishes initial ViewModel"),
    ("L2", "separate UI process receives + renders ViewModel"),
    ("L3", "typed SendMessage command + ACK"),
    ("L4", "oversized frame rejected fail-closed by core"),
    ("L5", "clean exits + no leaked content"),
];

// Host-side independent serial-log assertions (fail if any marker is missing).
const REQUIRED_MARKERS: [(&str, &str); 23] = [
    (
        "core_started_pid",
        r"started /apps/indigo-core as pid (\d+)",
    ),
    (
        "core_start",
        r"indigo-core-live: start role=core arch=aarch64 capability_net=absent protocol=3",
    ),
    (
        "core_listening",
        r"indigo-core-live: listening path=/dev/violet/ipc/listen/indigo-core service=indigo-core",
    ),
    (
        "core_home_requested",
        r"indigo-core-live: home_requested=true",
    ),
    (
        "core_peer_accepted",
        r"indigo-core-live: peer_accepted identity=indigo-ui ok=true",
    ),
    (
        "core_initial_view_model",
        r"indigo-core-live: initial_view_model_published seq=1 updates=1 status=online transcript_lines=1 sanitized=true",
    ),
    (
        "core_command_received",
        r"indigo-core-live: command_received request_id=1 type=SendMessage text_len=14 queued=true ack_sent=true handler_pending=0",
    ),
    (
        "core_command_result",
        r"indigo-core-live: command_result request_id=1 code=14 fail_closed=true",
    ),
    (
        "core_malformed_rejected",
        r"indigo-core-live: malformed_frame_rejected fail_closed=true oversized=true reason=oversized_ui_payload payload_len=16385 max=16384 server_closed=true handler_pending=0 state_unchanged=true",
    ),
    ("core_done", r"indigo-core-live: done exit=0"),
    (
        "core_exit_0",
        r"indigo-core \(pid (\d+)\) exited with status 0",
    ),
    ("ui_started_pid", r"started /apps/indigo-ui as pid (\d+)"),
    (
        "ui_start",
        r"indigo-ui-live: start role=ui arch=aarch64 capability_net=absent ipc_connect=/dev/violet/ipc/connect/indigo-core",
    ),
    (
        "ui_connected",
        r"indigo-ui-live: connected path=/dev/violet/ipc/connect/indigo-core peer=indigo-core ok=true",
    ),
    (
        "ui_view_model_received",
        r"indigo-ui-live: view_model_received status=online transcript_lines=1 draft_len=0 banner_present=false sanitized=true",
    ),
    (
        "ui_frame_rendered",
        r"indigo-ui-live: frame_rendered frame_hash=[0-9a-f]{16} band_zero=true status=online transcript_lines=1 width=720 height=1600 band_rows=32 presented=true",
    ),
    (
        "ui_command_sent",
        r"indigo-ui-live: command_sent request_id=1 type=SendMessage text_len=14 flushed=1 in_flight=1",
    ),
    (
        "ui_command_ack",
        r"indigo-ui-live: command_ack request_id=1 in_flight=0 acked=true",
    ),
    (
        "ui_command_failed",
        r"indigo-ui-live: command_failed request_id=1 code=14 in_flight=0 fail_closed=true rolled_back=true",
    ),
    (
        "ui_probe_sent",
        r"indigo-ui-live: malformed_probe_sent oversized=true request_id=2 payload_len=16385 max=16384",
    ),
    (
        "ui_probe_rejected",
        r"indigo-ui-live: malformed_probe_rejected request_id=2 code=2 fail_closed=true in_flight=0",
    ),
    ("ui_done", r"indigo-ui-live: done exit=0"),
    ("ui_exit_0", r"indigo-ui \(pid (\d+)\) exited with status 0"),
];

const LOG_SCAN_NEEDLES: [(&str, &str); 7] = [
    ("command_text", "live-ipc proof"),
    ("live_user_id", "@live-ui-proof"),
    ("live_device_id", "LIVEPROOF"),
    ("token_prefix", "syt_"),
    ("authorization_bearer", "Authorization: Bearer"),
    ("bearer_word", "Bearer "),
    ("private_key", "BEGIN PRIVATE KEY"),
];

fn log(msg: &str) {
    println!("live-ipc-e2e: {msg}");
}

fn fail(msg: &str) {
    eprintln!("live-ipc-e2e: FAIL — {msg}");
}

fn viewer_script() -> String {
    format!(
        "{}{}",
        live_ipc_scripts::VIEWER_HEADER,
        live_ipc_scripts::JOURNEY_BODY
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RunArgs {
    pub(crate) image: String,
    pub(crate) json: PathBuf,
    pub(crate) md: PathBuf,
    pub(crate) logs_dir: PathBuf,
    pub(crate) no_build: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CliAction {
    Help,
    Run(RunArgs),
}

fn arg_value(args: &[String], index: &mut usize, arg: &str) -> Result<String, String> {
    if let Some((_, value)) = arg.split_once('=') {
        return Ok(value.to_string());
    }
    *index += 1;
    if *index >= args.len() {
        return Err(format!("argument {arg}: expected one argument"));
    }
    Ok(args[*index].clone())
}

fn parse_cli(args: &[String], root: &Path) -> Result<CliAction, String> {
    let default_image = {
        let base = env::var_os("VIOLETOS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.parent().unwrap_or(Path::new("/")).join("violetos"));
        base.join("build/sel4/qemu-aarch64")
    };
    let mut parsed = RunArgs {
        image: default_image.to_string_lossy().into_owned(),
        json: root.join("output/live-ipc-e2e.json"),
        md: root.join("output/live-ipc-e2e.md"),
        logs_dir: root.join("build/e2e/live-ipc-logs"),
        no_build: false,
    };
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            return Ok(CliAction::Help);
        }
        let name = arg.split_once('=').map(|(n, _)| n).unwrap_or(arg);
        match name {
            "--image" => {
                parsed.image = arg_value(args, &mut i, arg)?;
            }
            "--json" => {
                parsed.json = PathBuf::from(arg_value(args, &mut i, arg)?);
            }
            "--md" => {
                parsed.md = PathBuf::from(arg_value(args, &mut i, arg)?);
            }
            "--logs-dir" => {
                parsed.logs_dir = PathBuf::from(arg_value(args, &mut i, arg)?);
            }
            "--headless" => {
                if arg.contains('=') {
                    return Err("argument --headless: ignored explicit argument".to_string());
                }
            }
            "--no-build" => {
                parsed.no_build = true;
            }
            _ => return Err(format!("unrecognized arguments: {arg}")),
        }
        i += 1;
    }
    Ok(CliAction::Run(parsed))
}

// ------------------------------------------------------- mini regex matcher

#[derive(Debug, Clone)]
enum Tok {
    Lit(u8),
    DigitPlus,
    Class {
        ranges: Vec<(u8, u8)>,
        min: usize,
        max: Option<usize>,
    },
    GroupDigitPlus {
        idx: usize,
    },
}

fn parse_tokens(pattern: &str) -> Vec<Tok> {
    let b = pattern.as_bytes();
    let mut i = 0usize;
    let mut toks = Vec::new();
    let mut groups = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            if i + 1 < b.len() {
                let c = b[i + 1];
                if c == b'd' && i + 2 < b.len() && b[i + 2] == b'+' {
                    toks.push(Tok::DigitPlus);
                    i += 3;
                    continue;
                }
                toks.push(Tok::Lit(c));
                i += 2;
                continue;
            }
            toks.push(Tok::Lit(b'\\'));
            i += 1;
            continue;
        }
        if b[i] == b'(' && b.len() >= i + 5 && &b[i..i + 5] == b"(\\d+)" {
            toks.push(Tok::GroupDigitPlus { idx: groups });
            groups += 1;
            i += 5;
            continue;
        }
        if b[i] == b'[' {
            let mut j = i + 1;
            let mut ranges = Vec::new();
            while j < b.len() && b[j] != b']' {
                if j + 2 < b.len() && b[j + 1] == b'-' && b[j + 2] != b']' {
                    ranges.push((b[j], b[j + 2]));
                    j += 3;
                } else {
                    ranges.push((b[j], b[j]));
                    j += 1;
                }
            }
            if j < b.len() && b[j] == b']' {
                j += 1;
            }
            let (min, max) = if j < b.len() && b[j] == b'{' {
                let end = b[j..]
                    .iter()
                    .position(|&c| c == b'}')
                    .map(|p| j + p)
                    .unwrap_or(b.len());
                let count: usize = std::str::from_utf8(&b[j + 1..end])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                j = (end + 1).min(b.len());
                (count, Some(count))
            } else if j < b.len() && b[j] == b'+' {
                j += 1;
                (1, None)
            } else if j < b.len() && b[j] == b'*' {
                j += 1;
                (0, None)
            } else if j < b.len() && b[j] == b'?' {
                j += 1;
                (0, Some(1))
            } else {
                (1, Some(1))
            };
            toks.push(Tok::Class { ranges, min, max });
            i = j;
            continue;
        }
        toks.push(Tok::Lit(b[i]));
        i += 1;
    }
    toks
}

fn class_matches(ranges: &[(u8, u8)], c: u8) -> bool {
    ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi)
}

fn match_tokens(
    toks: &[Tok],
    ti: usize,
    text: &[u8],
    pos: usize,
    groups: &mut Vec<Option<(usize, usize)>>,
) -> Option<usize> {
    if ti == toks.len() {
        return Some(pos);
    }
    match &toks[ti] {
        Tok::Lit(c) => {
            if text.get(pos) == Some(c) {
                match_tokens(toks, ti + 1, text, pos + 1, groups)
            } else {
                None
            }
        }
        Tok::DigitPlus => {
            let mut count = 0usize;
            while pos + count < text.len() && text[pos + count].is_ascii_digit() {
                count += 1;
            }
            for k in (1..=count).rev() {
                if let Some(end) = match_tokens(toks, ti + 1, text, pos + k, groups) {
                    return Some(end);
                }
            }
            None
        }
        Tok::GroupDigitPlus { idx } => {
            let mut count = 0usize;
            while pos + count < text.len() && text[pos + count].is_ascii_digit() {
                count += 1;
            }
            while groups.len() <= *idx {
                groups.push(None);
            }
            let prior = groups[*idx];
            for k in (1..=count).rev() {
                groups[*idx] = Some((pos, pos + k));
                if let Some(end) = match_tokens(toks, ti + 1, text, pos + k, groups) {
                    return Some(end);
                }
            }
            groups[*idx] = prior;
            None
        }
        Tok::Class { ranges, min, max } => {
            let limit = max.unwrap_or(usize::MAX);
            let mut count = 0usize;
            while count < limit
                && pos + count < text.len()
                && class_matches(ranges, text[pos + count])
            {
                count += 1;
            }
            if count < *min {
                return None;
            }
            for k in (*min..=count).rev() {
                if let Some(end) = match_tokens(toks, ti + 1, text, pos + k, groups) {
                    return Some(end);
                }
            }
            None
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RegexMatch {
    full: String,
    groups: Vec<String>,
}

fn regex_search(pattern: &str, text: &str) -> Option<RegexMatch> {
    let toks = parse_tokens(pattern);
    let bytes = text.as_bytes();
    for start in 0..=bytes.len() {
        let mut groups: Vec<Option<(usize, usize)>> = Vec::new();
        if let Some(end) = match_tokens(&toks, 0, bytes, start, &mut groups) {
            let full = text.get(start..end).unwrap_or("").to_string();
            let gs = groups
                .into_iter()
                .map(|g| {
                    g.map(|(a, b)| text.get(a..b).unwrap_or("").to_string())
                        .unwrap_or_default()
                })
                .collect();
            return Some(RegexMatch { full, groups: gs });
        }
    }
    None
}

// --------------------------------------------------------- marker evaluation

#[derive(Debug, Default)]
pub(crate) struct MarkerEval {
    pub(crate) markers: BTreeMap<String, String>,
    pub(crate) pids: BTreeMap<String, String>,
    pub(crate) missing: Vec<String>,
    pub(crate) errors: Vec<String>,
}

fn evaluate_markers(log_text: &str) -> MarkerEval {
    let mut eval = MarkerEval::default();
    let pid_marker_names = [
        ("core_started_pid", "core_started"),
        ("core_exit_0", "core_exited"),
        ("ui_started_pid", "ui_started"),
        ("ui_exit_0", "ui_exited"),
    ];
    for (key, pattern) in REQUIRED_MARKERS {
        match regex_search(pattern, log_text) {
            None => eval.missing.push(key.to_string()),
            Some(m) => {
                eval.markers.insert(key.to_string(), m.full);
                if let Some((_, pid_name)) = pid_marker_names.iter().find(|(k, _)| *k == key) {
                    if let Some(pid) = m.groups.first() {
                        if !pid.is_empty() {
                            eval.pids.insert((*pid_name).to_string(), pid.clone());
                        }
                    }
                }
            }
        }
    }
    if !eval.missing.is_empty() {
        eval.errors.push(format!(
            "missing serial markers: {}",
            eval.missing.join(", ")
        ));
    }
    if let (Some(core), Some(ui)) = (eval.pids.get("core_started"), eval.pids.get("ui_started")) {
        if core == ui {
            eval.errors
                .push("indigo-core and indigo-ui share the same pid".to_string());
        }
    }
    for role in ["core", "ui"] {
        if let (Some(started), Some(exited)) = (
            eval.pids.get(&format!("{role}_started")),
            eval.pids.get(&format!("{role}_exited")),
        ) {
            if started != exited {
                eval.errors.push(format!(
                    "{role} exit pid {exited} differs from start pid {started}"
                ));
            }
        }
    }
    if log_text.contains("panicked at") {
        eval.errors.push("guest log contains a panic".to_string());
    }
    if log_text.contains("result=fail") {
        eval.errors
            .push("guest log contains a result=fail line".to_string());
    }
    eval
}

// ----------------------------------------------------------- image checks

fn parse_manifests(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut blocks: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(name) = line.strip_prefix('@') {
            let name = name.trim().to_string();
            blocks.insert(name.clone(), Vec::new());
            current = Some(name);
        } else if !line.is_empty() {
            if let Some(name) = &current {
                if let Some(block) = blocks.get_mut(name) {
                    block.push(line.to_string());
                }
            }
        }
    }
    blocks
}

fn validate_live_image(cpio: &[u8]) -> Option<String> {
    for app in ["indigo-core", "indigo-ui", "indigo-net"] {
        if e2e::cpio_file_size(cpio, &format!("apps/{app}")) <= 0 {
            return Some(format!("initfs.cpio has no apps/{app}"));
        }
    }
    let manifest_text =
        String::from_utf8_lossy(e2e::cpio_file_bytes(cpio, "apps/.manifests")).into_owned();
    let manifests = parse_manifests(&manifest_text);
    let core = manifests.get("indigo-core");
    let ui = manifests.get("indigo-ui");
    let net = manifests.get("indigo-net");
    if core.is_none() || ui.is_none() || net.is_none() {
        let keys: Vec<String> = manifests.keys().cloned().collect();
        return Some(format!(
            "initfs.cpio missing live manifests (have {})",
            e2e::py_repr_list(&keys)
        ));
    }
    let core = core.unwrap();
    let ui = ui.unwrap();
    let net = net.unwrap();
    for line in ["ipc: connect indigo-net", "ipc: accept indigo-ui"] {
        if !core.iter().any(|l| l == line) {
            return Some(format!(
                "live indigo-core manifest missing {}: {}",
                e2e::py_repr_str(line),
                e2e::py_repr_list(core)
            ));
        }
    }
    if core
        .iter()
        .any(|l| l.starts_with("caps:") || l.starts_with("serve:"))
    {
        return Some(format!(
            "live indigo-core manifest must not request caps/serve: {}",
            e2e::py_repr_list(core)
        ));
    }
    if !ui.iter().any(|l| l == "ipc: connect indigo-core") {
        return Some(format!(
            "live indigo-ui manifest missing connect grant: {}",
            e2e::py_repr_list(ui)
        ));
    }
    if ui.iter().any(|l| l.starts_with("ipc: accept")) {
        return Some(format!(
            "live indigo-ui manifest must not accept peers: {}",
            e2e::py_repr_list(ui)
        ));
    }
    let caps: Vec<String> = ui
        .iter()
        .filter(|l| l.starts_with("caps:"))
        .cloned()
        .collect();
    if caps.len() != 1 || caps[0] != "caps:" {
        return Some(format!(
            "live indigo-ui manifest must have empty caps: {}",
            e2e::py_repr_list(ui)
        ));
    }
    if !net.iter().any(|l| l == "ipc: accept indigo-core") {
        return Some(format!(
            "indigo-net manifest missing accept grant: {}",
            e2e::py_repr_list(net)
        ));
    }
    if !net.iter().any(|l| l == "caps: net") {
        return Some(format!(
            "indigo-net manifest missing caps: net: {}",
            e2e::py_repr_list(net)
        ));
    }
    None
}

fn ensure_live_image(
    root: &Path,
    image: &Path,
    violet: &Path,
    no_build: bool,
) -> Result<(Vec<u8>, Option<Value>), String> {
    let cpio_path = image.join("initfs.cpio");
    let cpio = if cpio_path.is_file() {
        fs::read(&cpio_path).unwrap_or_default()
    } else {
        Vec::new()
    };
    let problem = if cpio.is_empty() {
        Some("missing initfs.cpio".to_string())
    } else {
        validate_live_image(&cpio)
    };
    let prov = crate::provenance::check_stamp(root, "stage3-live-ipc", image, violet, None);
    if problem.is_none() && prov.ok {
        return Ok((cpio, prov.stamp));
    }
    let mut reasons = Vec::new();
    if let Some(p) = &problem {
        reasons.push(p.clone());
    }
    if !prov.ok {
        reasons.push(prov.reason.clone());
    }
    let reason = reasons.join("; ");
    if no_build {
        return Err(format!(
            "{} is not a fresh live-IPC image ({reason}); run cargo xtask build stage3-live-ipc and cargo xtask package stage3-live-ipc",
            image.display()
        ));
    }
    log(&format!(
        "image is stale or not the live-IPC image ({reason}); building and packaging"
    ));
    let envs = vec![
        ("VIOLETOS_DIR".to_string(), violet.display().to_string()),
        ("INDIGO_IMAGE_DIR".to_string(), image.display().to_string()),
    ];
    e2e::run_xtask_subcommand(root, &["build", "stage3-live-ipc"], &envs)?;
    e2e::run_xtask_subcommand(root, &["package", "stage3-live-ipc"], &envs)?;
    let cpio =
        fs::read(&cpio_path).map_err(|e| format!("cannot read {}: {e}", cpio_path.display()))?;
    if let Some(problem) = validate_live_image(&cpio) {
        return Err(format!("packaged image is not a live-IPC image: {problem}"));
    }
    let prov = crate::provenance::check_stamp(root, "stage3-live-ipc", image, violet, None);
    if !prov.ok {
        return Err(format!(
            "packaged image provenance check failed: {}",
            prov.reason
        ));
    }
    Ok((cpio, prov.stamp))
}

fn py_value_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(b) => (if *b { "True" } else { "False" }).to_string(),
        Value::Null => "None".to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn value_nonempty(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

fn write_summary_files(
    args: &RunArgs,
    summary: &Value,
    results: &BTreeMap<String, Value>,
    markers: &BTreeMap<String, String>,
    pids: &BTreeMap<String, String>,
    errors: &[String],
) {
    let json_path = &args.json;
    if let Some(parent) = json_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut text = serde_json::to_string_pretty(summary).unwrap_or_else(|_| "{}".to_string());
    text.push('\n');
    let _ = fs::write(json_path, text);

    let pass = summary
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or("FAIL");
    let mut md_lines: Vec<String> = vec![
        "# Live-IPC E2E — two-process emulator journey results".to_string(),
        String::new(),
        format!("- **Result:** {pass}"),
        format!(
            "- **Timestamp:** {}",
            summary.get("timestamp").and_then(Value::as_str).unwrap_or("")
        ),
        "- **Scope:** VioletOS AArch64 QEMU emulator journey only. Full Gate 3C".to_string(),
        "  (handset touch, display, frame-budget), Gate 3D and all hardware".to_string(),
        "  validation remain **OPEN** (see `tools/e2e/hil.md`).".to_string(),
        format!(
            "- **VioletOS pin:** `{}`",
            summary
                .get("violetos_pin")
                .and_then(Value::as_str)
                .unwrap_or("")
        ),
        format!(
            "- **VioletOS built commit:** `{}` (tree `{}`)",
            summary
                .get("violetos_built_commit")
                .and_then(Value::as_str)
                .unwrap_or(""),
            summary
                .get("violetos_built_tree")
                .and_then(Value::as_str)
                .unwrap_or("")
        ),
        format!(
            "- **Image provenance:** Indigo `{}`, inputs `{}`",
            summary
                .pointer("/image_provenance/indigo_commit")
                .and_then(Value::as_str)
                .unwrap_or(""),
            summary
                .pointer("/image_provenance/build_inputs_sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
        ),
        format!(
            "- **Processes:** core pid `{}` (exit pid `{}`), UI pid `{}` (exit pid `{}`) — two separate processes",
            pids.get("core_started").map(String::as_str).unwrap_or("?"),
            pids.get("core_exited").map(String::as_str).unwrap_or("?"),
            pids.get("ui_started").map(String::as_str).unwrap_or("?"),
            pids.get("ui_exited").map(String::as_str).unwrap_or("?")
        ),
        format!(
            "- **Machine-readable:** `{}` (sibling of this file)",
            json_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
        ),
        String::new(),
        "| Phase | What | Result | Evidence |".to_string(),
        "| --- | --- | --- | --- |".to_string(),
    ];
    for (pid, name) in PHASES {
        let result = &results[pid];
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("FAIL");
        let ev = result.get("evidence").and_then(Value::as_object);
        let mut bits = Vec::new();
        if let Some(ev) = ev {
            for key in [
                "core_pid",
                "ui_pid",
                "frame_hash",
                "request_id",
                "rejection_code",
            ] {
                if let Some(v) = ev.get(key) {
                    if value_nonempty(v) {
                        bits.push(format!("{key}={}", py_value_str(v)));
                    }
                }
            }
        }
        let checks = result
            .get("checks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let ev_txt = if bits.is_empty() {
            checks
                .iter()
                .take(3)
                .map(|c| c.as_str().unwrap_or("").to_string())
                .collect::<Vec<_>>()
                .join("; ")
        } else {
            bits.join(", ")
        };
        md_lines.push(format!("| {pid} | {name} | **{status}** | {ev_txt} |"));
    }
    md_lines.push(String::new());
    md_lines.push("## Serial-log markers (two-process proof)".to_string());
    md_lines.push(String::new());
    for (key, _) in REQUIRED_MARKERS {
        match markers.get(key) {
            Some(value) => md_lines.push(format!("- `{key}`: `{value}`")),
            None => md_lines.push(format!("- `{key}`: **MISSING**")),
        }
    }
    md_lines.push(String::new());
    md_lines.push("## Checks".to_string());
    md_lines.push(String::new());
    for (pid, name) in PHASES {
        let result = &results[pid];
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("FAIL");
        let checks = result
            .get("checks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|c| c.as_str().unwrap_or("").to_string())
            .collect::<Vec<_>>()
            .join(", ");
        md_lines.push(format!("- **{pid} {name}** — {status}: {checks}"));
    }
    if !errors.is_empty() {
        md_lines.push(String::new());
        md_lines.push("## Errors".to_string());
        md_lines.push(String::new());
        for e in errors {
            md_lines.push(format!("- {e}"));
        }
    }
    if let Some(parent) = args.md.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&args.md, format!("{}\n", md_lines.join("\n")));
}

pub(crate) fn run_cli(args: &[String]) -> i32 {
    let root = e2e::resolve(&crate::repo_root());
    let parsed = match parse_cli(args, &root) {
        Ok(CliAction::Help) => {
            println!("{HELP}\n\n{USAGE}");
            return 0;
        }
        Ok(CliAction::Run(a)) => a,
        Err(msg) => {
            eprintln!("xtask live-ipc-e2e: error: {msg}");
            eprintln!("{USAGE}");
            return 2;
        }
    };
    match run(&root, parsed) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{msg}");
            1
        }
    }
}

fn run(root: &Path, args: RunArgs) -> Result<i32, String> {
    let image = e2e::resolve(&e2e::resolve_image(&args.image, "live-ipc-e2e")?);
    let violet = match env::var_os("VIOLETOS_DIR") {
        Some(v) => e2e::resolve(&PathBuf::from(v)),
        None => e2e::resolve(
            image
                .ancestors()
                .nth(3)
                .ok_or_else(|| format!("cannot derive VioletOS root from {}", image.display()))?,
        ),
    };
    let (cpio, provenance_stamp) = ensure_live_image(root, &image, &violet, args.no_build)?;

    let work = root.join("build/e2e/live-ipc");
    let logs = args.logs_dir.clone();
    crate::fsutil::create_dir_all_700(&work)
        .map_err(|e| format!("xtask: cannot create {}: {e}", work.display()))?;
    fs::create_dir_all(&logs)
        .map_err(|e| format!("xtask: cannot create {}: {e}", logs.display()))?;
    let persist = work.join("image");
    e2e::stage_image(&image, &persist, true);
    let ev_path = work.join("live-ipc.evidence.json");
    let log_path = logs.join("live-ipc-guest.log");
    for p in [&ev_path, &log_path] {
        e2e::remove_if_present(p);
    }
    let envs = vec![
        ("VIOLET_ARCH".to_string(), "aarch64".to_string()),
        (
            "INDIGO_LIVE_TOOLS".to_string(),
            root.join("tools/e2e").display().to_string(),
        ),
        (
            "INDIGO_LIVE_LOG".to_string(),
            log_path.display().to_string(),
        ),
        (
            "INDIGO_LIVE_EVIDENCE".to_string(),
            ev_path.display().to_string(),
        ),
        (
            "INDIGO_LIVE_CPIO".to_string(),
            image.join("initfs.cpio").display().to_string(),
        ),
        ("VIOLETOS_DIR".to_string(), violet.display().to_string()),
    ];
    log("starting the live-IPC two-process journey (emulator; full 3C/3D stay open)");
    let rc = match e2e::run_viewer(&violet, &persist, &cpio, &viewer_script(), &envs, 4) {
        Ok(rc) => rc,
        Err(exc) => {
            fail(&format!("viewer launch failed: {exc}"));
            return Ok(1);
        }
    };

    let mut evidence: Option<Value> = None;
    if ev_path.is_file() {
        let text = e2e::read_lossy(&ev_path);
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => evidence = Some(v),
            Err(exc) => {
                fail(&format!("could not parse evidence: {exc}"));
                return Ok(1);
            }
        }
    }

    let mut errors: Vec<String> = Vec::new();
    if rc != 0 {
        errors.push(format!("viewer exited {rc}"));
    }
    match &evidence {
        None => errors.push("missing evidence file".to_string()),
        Some(ev) => {
            if let Some(list) = ev.get("errors").and_then(Value::as_array) {
                for item in list {
                    errors.push(item.as_str().unwrap_or("").to_string());
                }
            }
        }
    }

    let mut log_text = String::new();
    let mut log_hits: Vec<String> = Vec::new();
    if log_path.is_file() {
        log_text = e2e::read_lossy(&log_path);
        let needles: Vec<(&str, String)> = LOG_SCAN_NEEDLES
            .iter()
            .map(|(label, needle)| (*label, (*needle).to_string()))
            .collect();
        log_hits = e2e::scan_text(&log_text, &needles);
        if !log_hits.is_empty() {
            errors.push(format!(
                "guest log scan hits={}",
                e2e::py_repr_list(&log_hits)
            ));
        }
    } else {
        errors.push("missing guest log".to_string());
    }

    let marker_eval = evaluate_markers(&log_text);
    errors.extend(marker_eval.errors.clone());

    let mut results: BTreeMap<String, Value> = BTreeMap::new();
    for (pid, name) in PHASES {
        let entry = evidence
            .as_ref()
            .and_then(|e| e.get("phases"))
            .and_then(|p| p.get(pid));
        let passed = entry.and_then(|e| e.get("status")).and_then(Value::as_str) == Some("PASS");
        let checks = entry
            .and_then(|e| e.get("checks"))
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let ev = entry
            .and_then(|e| e.get("evidence"))
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));
        results.insert(
            pid.to_string(),
            json!({
                "id": pid,
                "name": name,
                "status": if passed { "PASS" } else { "FAIL" },
                "checks": checks,
                "evidence": ev,
            }),
        );
    }
    let all_phases_pass = PHASES
        .iter()
        .all(|(pid, _)| results[*pid].get("status").and_then(Value::as_str) == Some("PASS"));
    let overall_pass = errors.is_empty()
        && all_phases_pass
        && marker_eval.missing.is_empty()
        && log_hits.is_empty();

    let stamp = e2e::utc_timestamp();
    let built = provenance_stamp.unwrap_or_else(|| Value::Object(Map::new()));
    let built_str = |key: &str| {
        built
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let mut processes = Map::new();
    for (k, v) in &marker_eval.pids {
        processes.insert(k.clone(), Value::String(v.clone()));
    }
    let mut markers = Map::new();
    for (k, v) in &marker_eval.markers {
        markers.insert(k.clone(), Value::String(v.clone()));
    }
    let phases_json: Vec<Value> = PHASES
        .iter()
        .map(|(pid, _)| results[*pid].clone())
        .collect();
    let summary = json!({
        "stage": "live-ipc-e2e",
        "timestamp": stamp,
        "result": if overall_pass { "PASS" } else { "FAIL" },
        "mode": "emulator (VioletOS AArch64 QEMU)",
        "scope_note": "Two-process live IPC emulator journey only; full Gate 3C (handset touch/display/frame-budget), Gate 3D and all hardware validation remain OPEN.",
        "image_label": "violetos/build/sel4/qemu-aarch64",
        "violetos_pin": e2e::read_lossy(&root.join("violetos-pin.txt")).trim().to_string(),
        "violetos_built_commit": built_str("violetos_commit"),
        "violetos_built_tree": built_str("violetos_tree"),
        "violetos_built_diff_sha256": built_str("violetos_diff_sha256"),
        "image_provenance": {
            "indigo_commit": built_str("indigo_commit"),
            "indigo_tree": built_str("indigo_tree"),
            "indigo_diff_sha256": built_str("indigo_diff_sha256"),
            "build_inputs_sha256": built_str("build_inputs_sha256"),
            "artifacts": built.get("artifacts").cloned().unwrap_or_else(|| Value::Object(Map::new())),
        },
        "phases": phases_json,
        "processes": Value::Object(processes),
        "markers": Value::Object(markers),
        "guest_log_scans": {
            "clean": log_hits.is_empty(),
            "hits": log_hits,
            "bytes": log_text.len(),
        },
        "errors": errors,
    });
    write_summary_files(
        &args,
        &summary,
        &results,
        &marker_eval.markers,
        &marker_eval.pids,
        &errors,
    );

    println!();
    println!(
        "Live-IPC E2E — {}",
        if overall_pass { "PASS" } else { "FAIL" }
    );
    println!("{:<5} {:<46} Result", "Phase", "What");
    for (pid, name) in PHASES {
        println!(
            "{pid:<5} {name:<46} {}",
            results[pid]
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("FAIL")
        );
    }
    if !errors.is_empty() {
        println!("Errors:");
        for e in &errors {
            println!("  - {e}");
        }
    }
    println!("JSON: {}", args.json.display());
    println!("Markdown: {}", args.md.display());
    println!("Guest log: {}", log_path.display());
    Ok(if overall_pass { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_marker_log() -> String {
        let mut lines = Vec::new();
        for (_, pattern) in REQUIRED_MARKERS {
            let mut sample = String::new();
            let b = pattern.as_bytes();
            let mut i = 0usize;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    let c = b[i + 1];
                    if c == b'd' && i + 2 < b.len() && b[i + 2] == b'+' {
                        sample.push_str("123");
                        i += 3;
                        continue;
                    }
                    sample.push(c as char);
                    i += 2;
                    continue;
                }
                if b[i] == b'(' && b.len() >= i + 5 && &b[i..i + 5] == b"(\\d+)" {
                    sample.push_str("123");
                    i += 5;
                    continue;
                }
                if b[i] == b'[' {
                    let mut j = i + 1;
                    while j < b.len() && b[j] != b']' {
                        j += 1;
                    }
                    j += 1;
                    if j < b.len() && b[j] == b'{' {
                        let end = b[j..]
                            .iter()
                            .position(|&c| c == b'}')
                            .map(|p| j + p)
                            .unwrap_or(b.len());
                        let count: usize = std::str::from_utf8(&b[j + 1..end])
                            .unwrap()
                            .parse()
                            .unwrap();
                        sample
                            .push_str(&"0123456789abcdef".chars().take(count).collect::<String>());
                        j = end + 1;
                    }
                    i = j;
                    continue;
                }
                sample.push(b[i] as char);
                i += 1;
            }
            lines.push(sample);
        }
        lines.join("\n")
    }

    #[test]
    fn parse_cli_accepts_options_and_help() {
        let root = Path::new("/work/indigo");
        assert_eq!(
            parse_cli(&["--help".to_string()], root).unwrap(),
            CliAction::Help
        );
        assert_eq!(
            parse_cli(&["-h".to_string()], root).unwrap(),
            CliAction::Help
        );
        let parsed = parse_cli(
            &[
                "--image".to_string(),
                "/tmp/img".to_string(),
                "--json=out.json".to_string(),
                "--md".to_string(),
                "out.md".to_string(),
                "--logs-dir".to_string(),
                "/tmp/logs".to_string(),
                "--headless".to_string(),
                "--no-build".to_string(),
            ],
            root,
        )
        .unwrap();
        let CliAction::Run(args) = parsed else {
            panic!("expected run");
        };
        assert_eq!(args.image, "/tmp/img");
        assert_eq!(args.json, PathBuf::from("out.json"));
        assert_eq!(args.md, PathBuf::from("out.md"));
        assert_eq!(args.logs_dir, PathBuf::from("/tmp/logs"));
        assert!(args.no_build);
        assert!(parse_cli(&["--bogus".to_string()], root).is_err());
        assert!(parse_cli(&["--image".to_string()], root).is_err());
    }

    #[test]
    fn marker_matching_requires_every_marker_and_extracts_pids() {
        let raw = sample_marker_log();
        let distinct = raw
            .replace(
                "started /apps/indigo-ui as pid 123",
                "started /apps/indigo-ui as pid 456",
            )
            .replace(
                "indigo-ui (pid 123) exited with status 0",
                "indigo-ui (pid 456) exited with status 0",
            );
        let eval = evaluate_markers(&distinct);
        assert!(eval.missing.is_empty(), "missing: {:?}", eval.missing);
        assert!(eval.errors.is_empty(), "errors: {:?}", eval.errors);
        assert_eq!(eval.markers.len(), REQUIRED_MARKERS.len());
        assert_eq!(
            eval.pids.get("core_started").map(String::as_str),
            Some("123")
        );
        assert_eq!(
            eval.pids.get("core_exited").map(String::as_str),
            Some("123")
        );
        assert_eq!(eval.pids.get("ui_started").map(String::as_str), Some("456"));
        assert_eq!(eval.pids.get("ui_exited").map(String::as_str), Some("456"));

        // Same pid for core and ui is rejected explicitly.
        let equal = evaluate_markers(&raw);
        assert!(equal.missing.is_empty());
        assert_eq!(
            equal.errors,
            vec!["indigo-core and indigo-ui share the same pid"]
        );

        let missing_line = REQUIRED_MARKERS[4].1;
        let without = distinct
            .lines()
            .filter(|l| regex_search(missing_line, l).is_none())
            .collect::<Vec<_>>()
            .join("\n");
        let missing_eval = evaluate_markers(&without);
        assert_eq!(missing_eval.missing, vec!["core_peer_accepted"]);
        assert_eq!(
            missing_eval.errors,
            vec!["missing serial markers: core_peer_accepted"]
        );

        // A mismatched exit pid fails closed.
        let bad_exit = distinct.replace(
            "indigo-ui (pid 456) exited with status 0",
            "indigo-ui (pid 789) exited with status 0",
        );
        let bad = evaluate_markers(&bad_exit);
        assert_eq!(
            bad.errors,
            vec!["ui exit pid 789 differs from start pid 456"]
        );
    }

    #[test]
    fn validate_live_image_checks_manifests_fail_closed() {
        let error = validate_live_image(b"");
        assert_eq!(
            error.as_deref(),
            Some("initfs.cpio has no apps/indigo-core")
        );
    }
}

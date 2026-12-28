//! Stage 3 end-to-end emulator journey (`cargo xtask stage3-e2e`), ported
//! from the retired `tools/run_stage3_e2e.py`.
//!
//! The guest viewer scripts (embedded verbatim in `stage3_e2e_scripts.rs`)
//! run through VioletOS's Python QEMU harness; all host-side orchestration,
//! provenance verification, evidence aggregation, serial-log scanning and
//! JSON/markdown summaries are Rust.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::e2e;
use crate::stage3_e2e_scripts;

const USAGE: &str = "usage: cargo xtask stage3-e2e [-h] [--image IMAGE] [--json JSON] [--md MD] [--screenshots SCREENSHOTS] [--logs-dir LOGS_DIR] [--state-dir STATE_DIR] [--headless] [--no-build]";

const HELP: &str = "Stage 3 end-to-end emulator journey (VioletOS AArch64 QEMU).\n\nOne journey, ordered phases P1..P7 and a JSON + markdown summary.\nScope: emulator journey only. Full Gate 3C (handset touch, display,\nframe-budget) and Gate 3D (real Wi-Fi/WPA3, radio, battery, USB Diagnostics)\nremain OPEN.";

const PHASES: [(&str, &str); 7] = [
    ("P1", "first boot"),
    ("P2", "session create"),
    ("P3", "message round-trip over TLS 1.3"),
    ("P4", "lock / unlock"),
    ("P5", "reboot + resume"),
    ("P6", "stanza persistence"),
    ("P7", "clean shutdown"),
];

const EXIT_REBOOT: i32 = 42;

fn log(msg: &str) {
    println!("stage3-e2e: {msg}");
}

fn fail(msg: &str) {
    eprintln!("stage3-e2e: FAIL — {msg}");
}

fn viewer_script(boot_label: &str, body: &str) -> String {
    format!(
        "{}{}",
        stage3_e2e_scripts::VIEWER_HEADER.replace("__BOOT_LABEL__", boot_label),
        body
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RunArgs {
    pub(crate) image: String,
    pub(crate) json: PathBuf,
    pub(crate) md: PathBuf,
    pub(crate) screenshots: PathBuf,
    pub(crate) logs_dir: PathBuf,
    pub(crate) state_dir: PathBuf,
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
    let default_state = env::var_os("TEST_HOMESERVER_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("build/tmp/test-homeserver"));
    let mut parsed = RunArgs {
        image: default_image.to_string_lossy().into_owned(),
        json: root.join("output/stage3-e2e.json"),
        md: root.join("output/stage3-e2e.md"),
        screenshots: root.join("output/stage3-e2e"),
        logs_dir: root.join("build/e2e/logs"),
        state_dir: default_state,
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
            "--image" => parsed.image = arg_value(args, &mut i, arg)?,
            "--json" => parsed.json = PathBuf::from(arg_value(args, &mut i, arg)?),
            "--md" => parsed.md = PathBuf::from(arg_value(args, &mut i, arg)?),
            "--screenshots" => parsed.screenshots = PathBuf::from(arg_value(args, &mut i, arg)?),
            "--logs-dir" => parsed.logs_dir = PathBuf::from(arg_value(args, &mut i, arg)?),
            "--state-dir" => parsed.state_dir = PathBuf::from(arg_value(args, &mut i, arg)?),
            "--headless" => {
                if arg.contains('=') {
                    return Err("argument --headless: ignored explicit argument".to_string());
                }
            }
            "--no-build" => parsed.no_build = true,
            _ => return Err(format!("unrecognized arguments: {arg}")),
        }
        i += 1;
    }
    Ok(CliAction::Run(parsed))
}

fn value_to_u16(value: Option<&Value>) -> Option<u16> {
    match value? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.parse::<u16>().ok(),
        _ => None,
    }
}

struct HomeServer {
    cfg: Value,
    mapping: String,
    creds: Value,
}

fn ensure_test_homeserver(state: &Path) -> Result<HomeServer, String> {
    let cfg_path = state.join("test-config.json");
    let map_path = state.join("mapping.json");
    let ca_path = state.join("ca.pem");
    let creds_path = state.join("credentials.json");
    for p in [&cfg_path, &map_path, &ca_path, &creds_path] {
        if !p.is_file() {
            return Err(format!(
                "missing {}; run cargo xtask homeserver start and cargo xtask homeserver test-config first",
                p.display()
            ));
        }
    }
    let creds_text = fs::read_to_string(&creds_path).map_err(|e| format!("json error: {e}"))?;
    let creds: Value = serde_json::from_str(&creds_text).map_err(|e| format!("json error: {e}"))?;
    let tls_port = value_to_u16(creds.get("tls_port"))
        .ok_or_else(|| "invalid test homeserver tls_port".to_string())?;
    if !e2e::wait_port(tls_port, Duration::from_secs(2)) {
        return Err("test homeserver TLS proxy is not listening; start it with cargo xtask homeserver start (state: build/tmp/test-homeserver)".to_string());
    }
    let cfg_text = fs::read_to_string(&cfg_path).map_err(|e| format!("json error: {e}"))?;
    let cfg: Value = serde_json::from_str(&cfg_text).map_err(|e| format!("json error: {e}"))?;
    let mapping = e2e::read_lossy(&map_path).trim().to_string();
    Ok(HomeServer {
        cfg,
        mapping,
        creds,
    })
}

struct ProxyGuard {
    child: Child,
    _log: File,
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .arg(self.child.id().to_string())
            .status();
        for _ in 0..30 {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => sleep(Duration::from_millis(100)),
                Err(_) => break,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_untrusted_proxy(
    root: &Path,
    creds: &Value,
    work: &Path,
) -> Result<(ProxyGuard, String), String> {
    let hostname = creds
        .get("server_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing server_name".to_string())?
        .to_string();
    let http_port =
        value_to_u16(creds.get("http_port")).ok_or_else(|| "invalid http_port".to_string())?;
    let port = e2e::free_port();
    let d = work.join("untrusted-ca");
    if d.exists() {
        let _ = fs::remove_dir_all(&d);
    }
    crate::fsutil::create_dir_all_700(&d)
        .map_err(|e| format!("cannot create {}: {e}", d.display()))?;
    let out_dir = d.display().to_string();
    e2e::run_xtask_subcommand(
        root,
        &[
            "homeserver",
            "make-certs",
            "--out-dir",
            &out_dir,
            "--server-name",
            &hostname,
            "--ca-cn",
            "Indigo untrusted test CA",
        ],
        &[],
    )?;
    let srv_pem = d.join("server.pem");
    let srv_key = d.join("server-key.pem");
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(d.join("proxy.log"))
        .map_err(|e| format!("cannot open proxy.log: {e}"))?;
    let log_clone = log.try_clone().map_err(|e| format!("proxy log: {e}"))?;
    let exe = env::current_exe().map_err(|e| format!("cannot locate xtask binary: {e}"))?;
    let mut child = Command::new(exe)
        .args([
            "homeserver",
            "tls-proxy",
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            &port.to_string(),
            "--upstream-host",
            "127.0.0.1",
            "--upstream-port",
            &http_port.to_string(),
            "--cert",
            &srv_pem.display().to_string(),
            "--key",
            &srv_key.display().to_string(),
            "--server-name",
            &hostname,
        ])
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_clone))
        .spawn()
        .map_err(|e| format!("cannot start tls-proxy: {e}"))?;
    if !e2e::wait_port(port, Duration::from_secs(10)) {
        let _ = child.kill();
        let _ = child.wait();
        return Err("untrusted TLS proxy did not start".to_string());
    }
    let mapping = serde_json::to_string(&json!({ hostname: format!("127.0.0.1:{port}") }))
        .unwrap_or_else(|_| "{}".to_string());
    Ok((ProxyGuard { child, _log: log }, mapping))
}

fn ensure_e2e_image(
    root: &Path,
    image: &Path,
    violet: &Path,
    state: &Path,
    no_build: bool,
) -> Result<(Vec<u8>, Option<Value>), String> {
    let cpio_path = image.join("initfs.cpio");
    let cpio = if cpio_path.is_file() {
        fs::read(&cpio_path).unwrap_or_default()
    } else {
        Vec::new()
    };
    let apps_ok = !cpio.is_empty()
        && ["indigo-core", "indigo-net"]
            .iter()
            .all(|app| e2e::cpio_file_size(&cpio, &format!("apps/{app}")) > 0);
    let manifests_ok = !cpio.is_empty()
        && ["indigo-core", "indigo-net"]
            .iter()
            .all(|app| e2e::contains(&cpio, format!("@{app}\n").as_bytes()));
    let config_ok =
        !cpio.is_empty() && e2e::cpio_file_size(&cpio, "etc/indigo/test-config.json") > 0;
    let prov = crate::provenance::check_stamp(root, "stage3-e2e", image, violet, Some(state));
    if apps_ok && manifests_ok && config_ok && prov.ok {
        return Ok((cpio, prov.stamp));
    }
    let mut problems = Vec::new();
    if !apps_ok || !manifests_ok {
        problems.push("missing E2E apps/manifests".to_string());
    }
    if !config_ok {
        problems.push("missing test-config".to_string());
    }
    if !prov.ok {
        problems.push(prov.reason.clone());
    }
    let reason = problems.join("; ");
    if no_build {
        return Err(format!(
            "{} is not a fresh Stage 3 E2E image ({reason}); run cargo xtask build stage3-e2e and cargo xtask package stage3-e2e",
            image.display()
        ));
    }
    log(&format!(
        "image is stale or incomplete ({reason}); building and packaging Indigo/VioletOS image"
    ));
    let envs = vec![
        ("VIOLETOS_DIR".to_string(), violet.display().to_string()),
        (
            "TEST_HOMESERVER_STATE".to_string(),
            e2e::resolve(state).display().to_string(),
        ),
        ("INDIGO_IMAGE_DIR".to_string(), image.display().to_string()),
    ];
    e2e::run_xtask_subcommand(root, &["build", "stage3-e2e"], &envs)?;
    e2e::run_xtask_subcommand(root, &["package", "stage3-e2e"], &envs)?;
    let cpio = if cpio_path.is_file() {
        fs::read(&cpio_path).unwrap_or_default()
    } else {
        Vec::new()
    };
    let prov = crate::provenance::check_stamp(root, "stage3-e2e", image, violet, Some(state));
    if !prov.ok {
        return Err(format!(
            "packaged image provenance check failed: {}",
            prov.reason
        ));
    }
    if cpio.is_empty()
        || !["indigo-core", "indigo-net"]
            .iter()
            .all(|app| e2e::cpio_file_size(&cpio, &format!("apps/{app}")) > 0)
    {
        return Err(format!(
            "packaged image is missing the Stage 3 E2E apps: {}",
            image.display()
        ));
    }
    Ok((cpio, prov.stamp))
}

struct ScanInfo {
    hits: Vec<String>,
    bytes: u64,
}

type PhaseEntry = (String, Vec<String>, Map<String, Value>);

#[derive(Default)]
struct Accum {
    entries: BTreeMap<String, Vec<PhaseEntry>>,
    evidence: BTreeMap<String, Map<String, Value>>,
    errors: Vec<String>,
    log_scans: BTreeMap<String, ScanInfo>,
}

impl Accum {
    fn new() -> Self {
        let mut acc = Accum::default();
        for (pid, _) in PHASES {
            acc.entries.insert(pid.to_string(), Vec::new());
            acc.evidence.insert(pid.to_string(), Map::new());
        }
        acc
    }

    fn merge(&mut self, ev: Option<&Value>) {
        let Some(ev) = ev else {
            return;
        };
        if let Some(phases) = ev.get("phases").and_then(Value::as_object) {
            for (pid, entry) in phases {
                if !self.entries.contains_key(pid) {
                    continue;
                }
                let status = entry
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("FAIL")
                    .to_string();
                let checks: Vec<String> = entry
                    .get("checks")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|v| v.as_str().unwrap_or("").to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                let evidence = entry
                    .get("evidence")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                self.entries.entry(pid.clone()).or_default().push((
                    status,
                    checks,
                    evidence.clone(),
                ));
                let target = self.evidence.entry(pid.clone()).or_default();
                for (key, value) in evidence {
                    if target.contains_key(&key) && key != "error" {
                        if let Some(existing) = target.get_mut(&key) {
                            if let Some(arr) = existing.as_array_mut() {
                                if let Some(new_arr) = value.as_array() {
                                    arr.extend(new_arr.iter().cloned());
                                } else {
                                    arr.push(value.clone());
                                }
                            } else {
                                *existing = value.clone();
                            }
                        }
                    } else {
                        target.insert(key, value);
                    }
                }
            }
        }
        if let Some(errors) = ev.get("errors").and_then(Value::as_array) {
            for e in errors {
                self.errors.push(e.as_str().unwrap_or("").to_string());
            }
        }
    }
}

fn scan_boot_log(acc: &mut Accum, name: &str, log_path: &Path, cfg: &Value) {
    let cfg_str = |key: &str| {
        cfg.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let needles: Vec<(&str, String)> = vec![
        ("canary_message", cfg_str("canary_message")),
        ("password", cfg_str("password")),
        ("unlock_passphrase", cfg_str("unlock_passphrase")),
        ("token_prefix", "syt_".to_string()),
        ("authorization_bearer", "Authorization: Bearer".to_string()),
        ("bearer_word", "Bearer ".to_string()),
        ("matrix_org_host", "matrix.org".to_string()),
        ("message_plaintext_HELLO", "HELLO".to_string()),
        ("message_plaintext_ALPHA", "ALPHA".to_string()),
        ("message_plaintext_BRAVO", "BRAVO".to_string()),
        ("message_plaintext_CHARLIE", "CHARLIE".to_string()),
    ];
    let (hits, bytes) = if log_path.is_file() {
        (
            e2e::scan_log(log_path, &needles),
            fs::metadata(log_path).map(|m| m.len()).unwrap_or(0),
        )
    } else {
        (vec!["missing_log".to_string()], 0)
    };
    let clean = hits.is_empty();
    if !clean {
        acc.errors.push(format!(
            "{name}: guest log secret/content scan hits={}",
            e2e::py_repr_list(&hits)
        ));
    }
    acc.log_scans
        .insert(name.to_string(), ScanInfo { hits, bytes });
}

#[allow(clippy::too_many_arguments)]
fn run_boot_script(
    root: &Path,
    violet: &Path,
    image: &Path,
    cpio: &[u8],
    persist: &Path,
    fresh_disk: bool,
    name: &str,
    body: &str,
    env_extra: &[(&str, String)],
    work: &Path,
    logs: &Path,
    shots: &Path,
) -> Result<(i32, Option<Value>, PathBuf), String> {
    e2e::stage_image(image, persist, fresh_disk);
    let ev_path = work.join(format!("{name}.evidence.json"));
    let log_path = logs.join(format!("{name}-guest.log"));
    e2e::remove_if_present(&ev_path);
    e2e::remove_if_present(&log_path);
    let mut envs: Vec<(String, String)> = vec![
        ("VIOLET_ARCH".to_string(), "aarch64".to_string()),
        (
            "INDIGO_E2E_TOOLS".to_string(),
            root.join("tools/e2e").display().to_string(),
        ),
        ("INDIGO_E2E_LOG".to_string(), log_path.display().to_string()),
        (
            "INDIGO_E2E_EVIDENCE".to_string(),
            ev_path.display().to_string(),
        ),
        (
            "INDIGO_E2E_SCREENSHOTS".to_string(),
            shots.display().to_string(),
        ),
        (
            "INDIGO_E2E_CPIO".to_string(),
            image.join("initfs.cpio").display().to_string(),
        ),
        ("VIOLETOS_DIR".to_string(), violet.display().to_string()),
    ];
    for (k, v) in env_extra {
        if let Some(existing) = envs.iter_mut().find(|(key, _)| key == k) {
            existing.1 = v.clone();
        } else {
            envs.push((k.to_string(), v.clone()));
        }
    }
    let script = viewer_script(name, body);
    let rc = e2e::run_viewer(violet, persist, cpio, &script, &envs, 4)?;
    let evidence = if ev_path.is_file() {
        match fs::read_to_string(&ev_path) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(value) => Some(value),
                Err(exc) => {
                    log(&format!("could not parse evidence for {name}: {exc}"));
                    None
                }
            },
            Err(exc) => {
                log(&format!("could not parse evidence for {name}: {exc}"));
                None
            }
        }
    } else {
        None
    };
    Ok((rc, evidence, log_path))
}

fn get_evidence_value<'a>(ev: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = ev;
    for key in path {
        cur = cur.get(*key)?;
    }
    Some(cur)
}

fn phase_result(acc: &Accum, pid: &str, name: &str) -> Value {
    let entries = acc.entries.get(pid);
    let mut checks: Vec<Value> = Vec::new();
    let passed = if let Some(list) = entries {
        for (_, chks, _) in list {
            checks.extend(chks.iter().cloned().map(Value::String));
        }
        !list.is_empty() && list.iter().all(|(status, _, _)| status == "PASS")
    } else {
        false
    };
    let evidence = acc.evidence.get(pid).cloned().unwrap_or_default();
    json!({
        "id": pid,
        "name": name,
        "status": if passed { "PASS" } else { "FAIL" },
        "checks": checks,
        "evidence": Value::Object(evidence),
    })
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

pub(crate) fn run_cli(args: &[String]) -> i32 {
    let root = e2e::resolve(&crate::repo_root());
    let parsed = match parse_cli(args, &root) {
        Ok(CliAction::Help) => {
            println!("{HELP}\n\n{USAGE}");
            return 0;
        }
        Ok(CliAction::Run(a)) => a,
        Err(msg) => {
            eprintln!("xtask stage3-e2e: error: {msg}");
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
    let image = e2e::resolve(&e2e::resolve_image(&args.image, "stage3-e2e")?);
    let violet = match env::var_os("VIOLETOS_DIR") {
        Some(v) => e2e::resolve(&PathBuf::from(v)),
        None => e2e::resolve(
            image
                .ancestors()
                .nth(3)
                .ok_or_else(|| format!("cannot derive VioletOS root from {}", image.display()))?,
        ),
    };
    let state = args.state_dir.clone();
    let state_resolved = e2e::resolve(&state);
    let homeserver = ensure_test_homeserver(&state)?;
    let (cpio, provenance_stamp) =
        ensure_e2e_image(root, &image, &violet, &state_resolved, args.no_build)?;

    let work = root.join("build/e2e");
    let logs = args.logs_dir.clone();
    let shots = args.screenshots.clone();
    crate::fsutil::create_dir_all_700(&work)
        .map_err(|e| format!("xtask: cannot create {}: {e}", work.display()))?;
    fs::create_dir_all(&logs)
        .map_err(|e| format!("xtask: cannot create {}: {e}", logs.display()))?;
    fs::create_dir_all(&shots)
        .map_err(|e| format!("xtask: cannot create {}: {e}", shots.display()))?;
    e2e::clear_journey_screenshots(&shots);

    let (_proxy_guard, untrusted_mapping) =
        match start_untrusted_proxy(root, &homeserver.creds, &work) {
            Ok(pair) => pair,
            Err(exc) => {
                fail(&format!("could not start untrusted CA test server: {exc}"));
                return Ok(1);
            }
        };

    log("starting the Stage 3 E2E journey (emulator; full 3C/3D stay open)");
    let mut acc = Accum::new();
    let journey_persist = work.join("journey/image");
    log("[P1..P4] boot 1: fresh disk");
    let (rc1, ev1, log1) = run_boot_script(
        root,
        &violet,
        &image,
        &cpio,
        &journey_persist,
        true,
        "boot1",
        stage3_e2e_scripts::BOOT1_BODY,
        &[("VIOLET_NET_HOSTS", homeserver.mapping.clone())],
        &work,
        &logs,
        &shots,
    )?;
    acc.merge(ev1.as_ref());
    scan_boot_log(&mut acc, "boot1", &log1, &homeserver.cfg);
    let e0 = ev1
        .as_ref()
        .and_then(|ev| get_evidence_value(ev, &["phases", "P2", "evidence", "epoch_e0"]))
        .filter(|v| !v.is_null())
        .cloned();
    if rc1 != EXIT_REBOOT {
        acc.errors
            .push(format!("boot1 did not end with a reboot signal (rc={rc1})"));
    }

    if let Some(e0) = e0 {
        let e0_str = py_value_str(&e0);
        log("[P5..P6] boot 2: resume, rollback guard, several stanzas");
        let (rc2, ev2, log2) = run_boot_script(
            root,
            &violet,
            &image,
            &cpio,
            &journey_persist,
            false,
            "boot2",
            stage3_e2e_scripts::BOOT2_BODY,
            &[
                ("VIOLET_NET_HOSTS", homeserver.mapping.clone()),
                ("INDIGO_E2E_E0", e0_str.clone()),
            ],
            &work,
            &logs,
            &shots,
        )?;
        acc.merge(ev2.as_ref());
        scan_boot_log(&mut acc, "boot2", &log2, &homeserver.cfg);
        let final_frame = ev2
            .as_ref()
            .and_then(|ev| get_evidence_value(ev, &["phases", "P6", "evidence", "frame_hash"]))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let final_digest = ev2
            .as_ref()
            .and_then(|ev| get_evidence_value(ev, &["phases", "P6", "evidence", "transcript_hash"]))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if rc2 != EXIT_REBOOT {
            acc.errors
                .push(format!("boot2 did not end with a reboot signal (rc={rc2})"));
        }
        if let (Some(final_frame), Some(final_digest)) = (final_frame, final_digest) {
            log("[P6..P7] boot 3: resume, frame-hash determinism, clean shutdown");
            let (rc3, ev3, log3) = run_boot_script(
                root,
                &violet,
                &image,
                &cpio,
                &journey_persist,
                false,
                "boot3",
                stage3_e2e_scripts::BOOT3_BODY,
                &[
                    ("VIOLET_NET_HOSTS", homeserver.mapping.clone()),
                    ("INDIGO_E2E_E0", e0_str.clone()),
                    ("INDIGO_E2E_FINAL_FRAME", final_frame),
                    ("INDIGO_E2E_FINAL_TRANSCRIPT", final_digest),
                ],
                &work,
                &logs,
                &shots,
            )?;
            acc.merge(ev3.as_ref());
            scan_boot_log(&mut acc, "boot3", &log3, &homeserver.cfg);
            if rc3 != 0 {
                acc.errors
                    .push(format!("boot3 did not shut down cleanly (rc={rc3})"));
            }
        } else {
            acc.errors
                .push("boot2 did not produce the final frame/transcript for boot3".to_string());
        }
    } else {
        acc.errors
            .push("boot1 did not record epoch E0; skipping resume/persistence boots".to_string());
    }

    log("[P3 untrusted CA] separate fresh boot against an untrusted server cert");
    let untrusted_persist = work.join("untrusted/image");
    let (rcu, evu, logu) = run_boot_script(
        root,
        &violet,
        &image,
        &cpio,
        &untrusted_persist,
        true,
        "untrusted",
        stage3_e2e_scripts::UNTRUSTED_BODY,
        &[("VIOLET_NET_HOSTS", untrusted_mapping.clone())],
        &work,
        &logs,
        &shots,
    )?;
    acc.merge(evu.as_ref());
    scan_boot_log(&mut acc, "untrusted", &logu, &homeserver.cfg);
    if rcu != 0 {
        acc.errors
            .push(format!("untrusted CA boot failed (rc={rcu})"));
    }

    let mut results: BTreeMap<String, Value> = BTreeMap::new();
    for (pid, name) in PHASES {
        results.insert(pid.to_string(), phase_result(&acc, pid, name));
    }
    let overall_pass = PHASES
        .iter()
        .all(|(pid, _)| results[*pid].get("status").and_then(Value::as_str) == Some("PASS"))
        && acc.errors.is_empty();

    let stamp = e2e::utc_timestamp();
    let screenshots = e2e::png_screenshots(&shots);
    let built = provenance_stamp.unwrap_or_else(|| Value::Object(Map::new()));
    let built_str = |key: &str| {
        built
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let mut log_scans = Map::new();
    for (name, info) in &acc.log_scans {
        log_scans.insert(
            name.clone(),
            json!({
                "clean": info.hits.is_empty(),
                "hits": info.hits,
                "bytes": info.bytes,
            }),
        );
    }
    let phases_json: Vec<Value> = PHASES
        .iter()
        .map(|(pid, _)| results[*pid].clone())
        .collect();
    let summary = json!({
        "stage": "stage3-e2e",
        "timestamp": stamp,
        "result": if overall_pass { "PASS" } else { "FAIL" },
        "mode": "emulator (VioletOS AArch64 QEMU)",
        "scope_note": "Emulator journey only; full Gate 3C handset touch/display/frame-budget and Gate 3D (Wi-Fi/WPA3, radio, battery, USB Diagnostics) remain OPEN.",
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
        "screenshots": screenshots,
        "guest_log_scans": Value::Object(log_scans),
        "errors": acc.errors,
    });
    write_summary_files(&args, &summary, &results, &screenshots, &acc);

    println!();
    println!(
        "Stage 3 E2E — {}",
        if overall_pass { "PASS" } else { "FAIL" }
    );
    println!("{:<5} {:<34} Result", "Phase", "What");
    for (pid, name) in PHASES {
        println!(
            "{pid:<5} {name:<34} {}",
            results[pid]
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("FAIL")
        );
    }
    if !acc.errors.is_empty() {
        println!("Errors:");
        for e in &acc.errors {
            println!("  - {e}");
        }
    }
    println!("JSON: {}", args.json.display());
    println!("Markdown: {}", args.md.display());
    println!("Screenshots: {}", shots.display());
    Ok(if overall_pass { 0 } else { 1 })
}

fn write_summary_files(
    args: &RunArgs,
    summary: &Value,
    results: &BTreeMap<String, Value>,
    screenshots: &[String],
    acc: &Accum,
) {
    if let Some(parent) = args.json.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut text = serde_json::to_string_pretty(summary).unwrap_or_else(|_| "{}".to_string());
    text.push('\n');
    let _ = fs::write(&args.json, text);

    let json_name = args
        .json
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let pass = summary
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or("FAIL");
    let mut md_lines: Vec<String> = vec![
        "# Stage 3 E2E — emulator journey results".to_string(),
        String::new(),
        format!("- **Result:** {pass}"),
        format!(
            "- **Timestamp:** {}",
            summary
                .get("timestamp")
                .and_then(Value::as_str)
                .unwrap_or("")
        ),
        "- **Scope:** VioletOS AArch64 QEMU emulator journey only. Full Gate 3C".to_string(),
        "  (handset touch, display, frame-budget) and Gate 3D (real Wi-Fi/WPA3,".to_string(),
        "  radio, battery, USB Diagnostics) remain **OPEN** (see `tools/e2e/hil.md`).".to_string(),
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
        format!("- **Machine-readable:** `{json_name}` (sibling of this file)"),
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
                "frame_hash",
                "frame_hash_after",
                "transcript_hash",
                "epoch_e0",
                "transcript_lines",
                "net_code",
                "files_fsynced",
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
    md_lines.push(String::new());
    md_lines.push("## Screenshots (real 720x1600 scanout)".to_string());
    md_lines.push(String::new());
    if screenshots.is_empty() {
        md_lines.push("- (none captured)".to_string());
    } else {
        for name in screenshots {
            md_lines.push(format!("- `{name}`"));
        }
    }
    if !acc.errors.is_empty() {
        md_lines.push(String::new());
        md_lines.push("## Errors".to_string());
        md_lines.push(String::new());
        for e in &acc.errors {
            md_lines.push(format!("- {e}"));
        }
    }
    if let Some(parent) = args.md.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&args.md, format!("{}\n", md_lines.join("\n")));
}

#[cfg(test)]
mod tests {
    use super::*;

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
                "--screenshots".to_string(),
                "/tmp/shots".to_string(),
                "--logs-dir".to_string(),
                "/tmp/logs".to_string(),
                "--state-dir".to_string(),
                "/tmp/state".to_string(),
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
        assert_eq!(args.screenshots, PathBuf::from("/tmp/shots"));
        assert_eq!(args.logs_dir, PathBuf::from("/tmp/logs"));
        assert_eq!(args.state_dir, PathBuf::from("/tmp/state"));
        assert!(args.no_build);
        assert!(parse_cli(&["--bogus".to_string()], root).is_err());
        assert!(parse_cli(&["--image".to_string()], root).is_err());
    }

    #[test]
    fn evidence_merge_and_phase_aggregation_match_expected_shapes() {
        let mut acc = Accum::new();
        let ev1 = json!({
            "phases": {
                "P1": {"status": "PASS", "checks": ["empty_transcript_rendered"],
                       "evidence": {"frame_hash": "aaaa", "band_zero": true}},
                "P3": {"status": "PASS", "checks": ["message_sent_tls13"],
                       "evidence": {"frame_hash": "bbbb", "egress_blocked": ["127.0.0.1"]}},
                "P6": {"status": "FAIL", "checks": ["bad"], "evidence": {"frame_hash": "old"}}
            },
            "errors": ["boot1 error"]
        });
        let ev2 = json!({
            "phases": {
                "P3": {"status": "PASS", "checks": ["untrusted_ca_rejected"],
                       "evidence": {"egress_blocked": ["169.254.169.254"], "net_code": 76}},
                "P6": {"status": "PASS", "checks": ["transcript_order_intact_after_reboot"],
                       "evidence": {"frame_hash": "cccc"}}
            }
        });
        acc.merge(Some(&ev1));
        acc.merge(Some(&ev2));
        assert_eq!(acc.errors, vec!["boot1 error"]);
        let p1 = phase_result(&acc, "P1", "first boot");
        assert_eq!(p1["status"], "PASS");
        assert_eq!(p1["evidence"]["frame_hash"], "aaaa");
        let p3 = phase_result(&acc, "P3", "message round-trip over TLS 1.3");
        assert_eq!(p3["status"], "PASS");
        assert_eq!(
            p3["checks"],
            json!(["message_sent_tls13", "untrusted_ca_rejected"])
        );
        assert_eq!(
            p3["evidence"]["egress_blocked"],
            json!(["127.0.0.1", "169.254.169.254"])
        );
        assert_eq!(p3["evidence"]["net_code"], 76);
        let p6 = phase_result(&acc, "P6", "stanza persistence");
        assert_eq!(p6["status"], "FAIL");
        assert_eq!(p6["evidence"]["frame_hash"], "cccc");
        let p7 = phase_result(&acc, "P7", "clean shutdown");
        assert_eq!(p7["status"], "FAIL");
        assert_eq!(p7["checks"], json!([]));
    }

    #[test]
    fn viewer_scripts_preserve_phase_markers_and_boot_label() {
        let script = viewer_script("boot1", stage3_e2e_scripts::BOOT1_BODY);
        assert!(script.starts_with("#!/usr/bin/env python3\n"));
        assert!(script.contains("\"boot\": \"boot1\""));
        assert!(script.contains("stage3-e2e: "));
        assert!(script.contains("indigo-e2e: session_create"));
        let script3 = viewer_script("boot3", stage3_e2e_scripts::BOOT3_BODY);
        assert!(script3.contains("indigo-e2e: shutdown "));
        assert!(script3.contains("\"boot\": \"boot3\""));
        let untrusted = viewer_script("untrusted", stage3_e2e_scripts::UNTRUSTED_BODY);
        assert!(untrusted.contains("untrusted_ca_rejected"));
    }
}

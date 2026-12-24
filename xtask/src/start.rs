//! Test-homeserver start, ported from scripts/test-homeserver-start.sh.
//! Kept behaviour-identical to the shell script, which stays in place.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use crate::homeserver::{guard_state_dir, read_line};
use crate::repo_root;

const START_HELP: &str = "Start a throwaway Synapse or Conduit test homeserver plus a TLS proxy for\nIndigo/VioletOS QEMU tests. All state (random credentials, config secrets,\nlocal CA and server certificate, database, logs) goes under an ignored\nbuild/ path, mode 0700/0600. Secrets are generated fresh per run and are\nnever printed: never commit the state directory, never paste its contents.\n\n  ./scripts/test-homeserver-start.sh [--implementation synapse|conduit] \\\n      [--name indigo-hs.test] [--http-port 8008] [--tls-port 8448] \\\n      [--state-dir build/tmp/test-homeserver] [--force] [--prepare-only]\n\nSynapse: set SYNAPSE_BIN to an existing synapse_homeserver binary; set\nTEST_HOMESERVER_DOCKER=1 to run a container image (default\nghcr.io/element-hq/synapse:latest, override with TEST_HOMESERVER_DOCKER_IMAGE;\nthe state dir is bind-mounted at the same absolute path); or set\nTEST_HOMESERVER_INSTALL=1 to create a venv under the state dir and install\nmatrix-synapse (TEST_HOMESERVER_SYNAPSE_SPEC may pin a version, e.g.\nmatrix-synapse==1.141.0).\n";

const PYCHK: &str = "\nimport ssl, sys\nv = ssl.OPENSSL_VERSION\nsys.exit(0 if v.startswith(\"OpenSSL 3\") or v.startswith(\"OpenSSL 4\") else 1)\n";

const PY_READY: &str = "\nimport sys, urllib.request\nurl = \"http://127.0.0.1:%s/_matrix/client/versions\" % sys.argv[1]\ntry:\n    with urllib.request.urlopen(url, timeout=2) as r:\n        body = r.read(65536)\n        ok = r.status == 200 and b'\"versions\"' in body\nexcept Exception:\n    ok = False\nsys.exit(0 if ok else 1)\n";

fn lossy(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn nonempty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn mode_of(p: &Path) -> Option<(bool, u32)> {
    fs::metadata(p).ok().map(|m| (m.is_file(), m.permissions().mode()))
}

/// `[ -x path ]`: exists and has an execute bit.
fn test_x(p: &Path) -> bool {
    mode_of(p).map(|(_, m)| m & 0o111 != 0).unwrap_or(false)
}

/// `command -v name`: first executable regular file on PATH.
fn command_v(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for d in env::split_paths(&path) {
        let d = if d.as_os_str().is_empty() { PathBuf::from(".") } else { d };
        let c = d.join(name);
        if mode_of(&c).map(|(f, m)| f && m & 0o111 != 0).unwrap_or(false) {
            return Some(c);
        }
    }
    None
}

fn kill0(pid: &str) -> bool {
    Command::new("kill")
        .arg("-0")
        .arg(pid)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn quiet(cmd: &mut Command) -> bool {
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

fn append_log(path: &Path) -> fs::File {
    OpenOptions::new().create(true).append(true).open(path).unwrap_or_else(|_| exit(1))
}

/// Run a command with stdout+stderr appended to `log`; returns success.
fn run_logged(cmd: &mut Command, log: &Path) -> bool {
    let out = append_log(log);
    let err = out.try_clone().unwrap_or_else(|_| exit(1));
    cmd.stdout(out).stderr(err);
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

/// Start a background job like `cmd >>log 2>&1 &`, returning its pid.
fn spawn_logged(cmd: &mut Command, log: &Path) -> u32 {
    let out = append_log(log);
    let err = out.try_clone().unwrap_or_else(|_| exit(1));
    cmd.stdout(out).stderr(err);
    match cmd.spawn() {
        Ok(child) => child.id(),
        Err(_) => exit(127),
    }
}

fn run_python_stdin(python: &str, code: &str, arg: Option<&str>) -> bool {
    let mut c = Command::new(python);
    c.arg("-");
    if let Some(a) = arg {
        c.arg(a);
    }
    c.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    c.spawn()
        .ok()
        .map(|mut ch| {
            if let Some(mut s) = ch.stdin.take() {
                let _ = s.write_all(code.as_bytes());
            }
            ch.wait().map(|s| s.success()).unwrap_or(false)
        })
        .unwrap_or(false)
}

fn pick_python() -> String {
    if let Some(p) = nonempty_env("TEST_HOMESERVER_PYTHON") {
        if test_x(Path::new(&p)) {
            return p;
        }
    }
    for cand in ["python3.13", "python3.12", "python3.11", "python3"] {
        if let Some(p) = command_v(cand) {
            if run_python_stdin(&lossy(&p), PYCHK, None) {
                return lossy(&p);
            }
        }
    }
    "python3".to_string()
}

fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

extern "C" {
    #[link_name = "umask"]
    fn libc_umask(mask: u32) -> u32;
}

struct Ctx {
    root: PathBuf,
    state: PathBuf,
}

impl Ctx {
    fn stop_now(&self) {
        let _ = Command::new(self.root.join("scripts/test-homeserver-stop.sh"))
            .arg("--state-dir")
            .arg(&self.state)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    /// The script's EXIT trap: on failure, report and stop what was started.
    fn fail_with(&self, rc: i32) -> ! {
        if rc != 0 {
            eprintln!(
                "test-homeserver-start: startup failed (rc={rc}); stopping processes; logs are in {}",
                lossy(&self.state)
            );
            self.stop_now();
        }
        exit(rc)
    }
}

fn docker_name_for(state: &Path) -> String {
    let base = state.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let filtered: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .take(40)
        .collect();
    format!("indigo-test-hs-{filtered}-{}", std::process::id())
}

fn write_pid(path: &Path, pid: u32) {
    let _ = fs::write(path, format!("{pid}\n"));
}

pub fn homeserver_start(args: &[String]) {
    // umask 077, as in the script.
    unsafe {
        libc_umask(0o077);
    }
    let root = repo_root();
    let python = pick_python();

    let mut imp = "synapse".to_string();
    let mut name = "indigo-hs.test".to_string();
    let mut http_port = "8008".to_string();
    let mut tls_port = "8448".to_string();
    let mut state_dir = lossy(&root.join("build/tmp/test-homeserver"));
    let mut force = false;
    let mut docker_mode = nonempty_env("TEST_HOMESERVER_DOCKER").unwrap_or_else(|| "0".to_string());
    let mut prepare_only = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let takes_value = matches!(a, "--implementation" | "-i" | "--name" | "--http-port" | "--tls-port" | "--state-dir");
        if takes_value {
            // bash: VAR="${2:-}"; shift 2. With no value left, bash 3.2's shift
            // fails and `set -e` ends the script silently with status 1.
            let Some(v) = args.get(i + 1).cloned() else { exit(1) };
            match a {
                "--implementation" | "-i" => imp = v,
                "--name" => name = v,
                "--http-port" => http_port = v,
                "--tls-port" => tls_port = v,
                _ => state_dir = v,
            }
            i += 2;
            continue;
        }
        match a {
            "--force" => force = true,
            "--prepare-only" => prepare_only = true,
            "--docker" => docker_mode = "1".to_string(),
            "-h" | "--help" => {
                print!("{START_HELP}");
                exit(0);
            }
            other => {
                eprintln!("test-homeserver-start: unknown argument: {other}");
                eprint!("{START_HELP}");
                exit(2);
            }
        }
        i += 1;
    }

    if imp != "synapse" && imp != "conduit" {
        eprintln!("test-homeserver-start: --implementation must be synapse or conduit");
        exit(2);
    }

    let state = guard_state_dir(&root, Path::new(&state_dir), "test-homeserver-start");
    let sd = lossy(&state);

    let mut prep: Vec<String> = vec![
        "--repo-root".into(),
        lossy(&root),
        "--state-dir".into(),
        sd.clone(),
        "--implementation".into(),
        imp.clone(),
        "--name".into(),
        name.clone(),
        "--http-port".into(),
        http_port.clone(),
        "--tls-port".into(),
        tls_port.clone(),
    ];
    if imp == "synapse" && docker_mode == "1" {
        prep.push("--bind-address".into());
        prep.push("0.0.0.0".into());
    }
    if force {
        prep.push("--force".into());
    }
    match Command::new(&python).arg(root.join("scripts/test-homeserver-prepare.py")).args(&prep).status() {
        Ok(s) if s.success() => {}
        Ok(s) => exit(exit_code_of(s)),
        Err(_) => exit(127),
    }
    if prepare_only {
        println!("homeserver: prepared only (no server started): {sd}");
        exit(0);
    }

    let ctx = Ctx { root: root.clone(), state: state.clone() };

    // Refuse to double-start if a recorded process is still alive.
    for pidfile in ["server.pid", "tls-proxy.pid"] {
        let pf = state.join(pidfile);
        if pf.is_file() {
            let pid = read_line(&pf);
            if !pid.is_empty() && kill0(&pid) {
                eprintln!("test-homeserver-start: process {pid} ({}) is still running; stop it first", lossy(&pf));
                exit(1);
            }
        }
    }

    // Find or install the homeserver binary (passwords never go on any command line).
    let mut server_bin = String::new();
    let mut log_file = state.join("synapse.log");
    let docker = imp == "synapse" && docker_mode == "1";
    if imp == "synapse" {
        if docker {
            server_bin.clear();
        } else if let Some(b) = nonempty_env("SYNAPSE_BIN") {
            server_bin = b;
        } else if test_x(&state.join("venv/bin/synapse_homeserver")) && state.join("venv/bin/synapse_homeserver").is_file() {
            server_bin = lossy(&state.join("venv/bin/synapse_homeserver"));
        } else if let Some(p) = command_v("synapse_homeserver") {
            server_bin = lossy(&p);
        } else if env::var("TEST_HOMESERVER_INSTALL").ok().as_deref() == Some("1") {
            let pip_log = state.join("pip.log");
            eprintln!("test-homeserver: installing matrix-synapse into {sd}/venv (logs: {})", lossy(&pip_log));
            if !run_logged(Command::new("python3").args(["-m", "venv"]).arg(state.join("venv")), &pip_log) {
                eprintln!("test-homeserver-start: python3 -m venv failed; see {}", lossy(&pip_log));
                exit(1);
            }
            let spec = nonempty_env("TEST_HOMESERVER_SYNAPSE_SPEC").unwrap_or_else(|| "matrix-synapse".into());
            if !run_logged(
                Command::new(state.join("venv/bin/python"))
                    .args(["-m", "pip", "install", "--quiet", "--disable-pip-version-check", &spec]),
                &pip_log,
            ) {
                eprintln!("test-homeserver-start: pip install matrix-synapse failed; see {}", lossy(&pip_log));
                exit(1);
            }
            server_bin = lossy(&state.join("venv/bin/synapse_homeserver"));
        } else {
            eprintln!("test-homeserver-start: synapse_homeserver not found.");
            eprintln!("  Set SYNAPSE_BIN=/path/to/synapse_homeserver, or TEST_HOMESERVER_INSTALL=1 to install it into {sd}/venv.");
            exit(1);
        }
    } else {
        if let Some(b) = nonempty_env("CONDUIT_BIN") {
            server_bin = b;
        } else if let Some(p) = command_v("conduit") {
            server_bin = lossy(&p);
        } else if let Some(p) = command_v("conduwuit") {
            server_bin = lossy(&p);
        } else {
            eprintln!("test-homeserver-start: conduit binary not found; set CONDUIT_BIN=/path/to/conduit");
            exit(1);
        }
        log_file = state.join("conduit.log");
    }

    let docker_image =
        nonempty_env("TEST_HOMESERVER_DOCKER_IMAGE").unwrap_or_else(|| "ghcr.io/element-hq/synapse:latest".into());
    let mut docker_name = String::new();
    if docker {
        if command_v("docker").is_none() {
            eprintln!("test-homeserver-start: docker client not found");
            exit(1);
        }
        if !quiet(Command::new("docker").arg("info")) {
            eprintln!("test-homeserver-start: docker daemon is not running; start Docker or use TEST_HOMESERVER_INSTALL=1");
            exit(1);
        }
        if !quiet(Command::new("docker").args(["image", "inspect", &docker_image])) {
            let pip_log = state.join("pip.log");
            eprintln!("test-homeserver: pulling {docker_image}");
            if !run_logged(Command::new("docker").args(["pull", &docker_image]), &pip_log) {
                eprintln!("test-homeserver-start: docker pull {docker_image} failed; see {}", lossy(&pip_log));
                exit(1);
            }
        }
        docker_name = docker_name_for(&state);
        let _ = fs::write(state.join("docker.name"), format!("{docker_name}\n"));
    } else if !test_x(Path::new(&server_bin)) {
        eprintln!("test-homeserver-start: homeserver binary is not executable: {server_bin}");
        exit(1);
    }

    // trap on_error EXIT is now in effect.
    let server_pid_path = state.join("server.pid");
    if docker {
        let mut c = Command::new("docker");
        c.args(["run", "--rm", "--name", &docker_name])
            .arg("-v")
            .arg(format!("{sd}:{sd}"))
            .args(["-w", &sd])
            .args(["-p", &format!("127.0.0.1:{http_port}:{http_port}")])
            .args(["--entrypoint", "python", &docker_image])
            .args(["-m", "synapse.app.homeserver", "-c"])
            .arg(state.join("homeserver.yaml"));
        write_pid(&server_pid_path, spawn_logged(&mut c, &log_file));
        let _ = fs::write(state.join("docker.name"), format!("{docker_name}\n"));
    } else {
        let cfg = if imp == "synapse" { "homeserver.yaml" } else { "conduit.toml" };
        // ( cd "$STATE_DIR" && exec "$SERVER_BIN" -c ... ): exec replaces the
        // subshell, so the recorded pid is the server itself.
        let mut c = Command::new(&server_bin);
        c.current_dir(&state).arg("-c").arg(state.join(cfg));
        write_pid(&server_pid_path, spawn_logged(&mut c, &log_file));
    }

    // Wait for the loopback HTTP listener to answer /_matrix/client/versions.
    let mut ready = false;
    let mut n = 0;
    while n < 90 {
        if run_python_stdin(&python, PY_READY, Some(&http_port)) {
            ready = true;
            break;
        }
        let spid = read_line(&server_pid_path);
        if !kill0(&spid) {
            eprintln!("test-homeserver-start: homeserver exited during startup; see {}", lossy(&log_file));
            ctx.fail_with(1);
        }
        sleep(Duration::from_secs(1));
        n += 1;
    }
    if !ready {
        eprintln!("test-homeserver-start: homeserver not ready within 90s; see {}", lossy(&log_file));
        ctx.fail_with(1);
    }

    // TLS terminator in front of the loopback HTTP listener.
    let mut proxy = Command::new(&python);
    proxy
        .arg(root.join("scripts/test-homeserver-tls-proxy.py"))
        .args(["--listen-host", "127.0.0.1", "--listen-port", &tls_port])
        .args(["--upstream-host", "127.0.0.1", "--upstream-port", &http_port])
        .arg("--cert")
        .arg(state.join("server.pem"))
        .arg("--key")
        .arg(state.join("server-key.pem"))
        .args(["--server-name", &name]);
    write_pid(&state.join("tls-proxy.pid"), spawn_logged(&mut proxy, &state.join("tls-proxy.log")));
    sleep(Duration::from_secs(1));

    // Register the ephemeral throwaway account (values stay in credentials.json).
    match Command::new(&python)
        .arg(root.join("scripts/test-homeserver-register.py"))
        .arg("--state-dir")
        .arg(&state)
        .args(["--url", &format!("http://127.0.0.1:{http_port}")])
        .status()
    {
        Ok(s) if s.success() => {}
        Ok(s) => ctx.fail_with(exit_code_of(s)),
        Err(_) => ctx.fail_with(127),
    }

    // Verify the exact host-side path the relay will use: TLS to 127.0.0.1:tls-port
    // with SNI/Host <name>, checked against the generated CA.
    match Command::new(&python)
        .arg(root.join("scripts/test-homeserver-check.py"))
        .arg("--state-dir")
        .arg(&state)
        .status()
    {
        Ok(s) if s.success() => {}
        Ok(s) => ctx.fail_with(exit_code_of(s)),
        Err(_) => ctx.fail_with(127),
    }

    println!("homeserver: started ({imp})");
    println!("state_dir: {sd}");
    println!("server_name: {name}");
    let mapping = fs::read(state.join("mapping.json")).unwrap_or_default();
    let mut m = String::from_utf8_lossy(&mapping).into_owned();
    while m.ends_with('\n') {
        m.pop();
    }
    println!("mapping (VIOLET_NET_HOSTS): {m}");
    println!("ca_cert (for VIOLET_SSL_CERTS): {}", lossy(&state.join("ca.pem")));
    println!("credentials_file: {} (mode 0600; values never printed)", lossy(&state.join("credentials.json")));
    println!("stop: {} --state-dir {sd} [--purge]", lossy(&root.join("scripts/test-homeserver-stop.sh")));
    exit(0);
}

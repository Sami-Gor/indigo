//! Test-homeserver start (`cargo xtask homeserver start`). Calls the xtask
//! Rust prepare, tls-proxy, register and check subcommands; no Python scripts
//! or inline Python run on this path.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use crate::homeserver::{guard_state_dir, stop_state};
use crate::pidfile::{read_pidfile, PidFileError};
use crate::repo_root;

/// Digest-pinned Synapse image used by Docker-mode test homeservers. The
/// version tag is kept alongside the immutable index digest; override only
/// with another digest-pinned reference via TEST_HOMESERVER_DOCKER_IMAGE.
pub(crate) const DEFAULT_SYNAPSE_IMAGE: &str = "ghcr.io/element-hq/synapse:v1.167.1@sha256:7349ce7195d8154b9aa1ba683cbae695d94b8eae172819bd3b372b94f2eb0550";

const START_HELP: &str = "Start a throwaway Synapse or Conduit test homeserver plus a TLS proxy for\nIndigo/VioletOS QEMU tests. All state (random credentials, config secrets,\nlocal CA and server certificate, database, logs) goes under an ignored\nbuild/ path, mode 0700/0600. Secrets are generated fresh per run and are\nnever printed: never commit the state directory, never paste its contents.\n\n  cargo xtask homeserver start [--implementation synapse|conduit] \\\n      [--name indigo-hs.test] [--http-port 8008] [--tls-port 8448] \\\n      [--state-dir build/tmp/test-homeserver] [--force] [--prepare-only]\n\nSynapse: set SYNAPSE_BIN to an existing synapse_homeserver binary; set\nTEST_HOMESERVER_DOCKER=1 to run a container image (default\nghcr.io/element-hq/synapse:v1.167.1@sha256:7349ce7195d8154b9aa1ba683cbae695d94b8eae172819bd3b372b94f2eb0550,\noverride with TEST_HOMESERVER_DOCKER_IMAGE; the state dir is bind-mounted at\nthe same absolute path); an existing\n<state-dir>/venv/bin/synapse_homeserver or synapse_homeserver on PATH is\nused too.\n";

fn lossy(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn nonempty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn mode_of(p: &Path) -> Option<(bool, u32)> {
    fs::metadata(p)
        .ok()
        .map(|m| (m.is_file(), m.permissions().mode()))
}

/// `[ -x path ]`: exists and has an execute bit.
fn test_x(p: &Path) -> bool {
    mode_of(p).map(|(_, m)| m & 0o111 != 0).unwrap_or(false)
}

/// `command -v name`: first executable regular file on PATH.
fn command_v(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for d in env::split_paths(&path) {
        let d = if d.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            d
        };
        let c = d.join(name);
        if mode_of(&c)
            .map(|(f, m)| f && m & 0o111 != 0)
            .unwrap_or(false)
        {
            return Some(c);
        }
    }
    None
}

fn kill0(pid: i32) -> bool {
    // Defense in depth: never probe pid 0/1 or a negative pid.
    if pid <= 1 {
        return false;
    }
    Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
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
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap_or_else(|_| exit(1))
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

fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Path to the running xtask binary, used to invoke its Rust homeserver
/// subcommands (prepare, tls-proxy, register, check) as child processes.
fn xtask_exe() -> PathBuf {
    env::current_exe().unwrap_or_else(|e| {
        eprintln!("test-homeserver-start: cannot resolve xtask executable: {e}");
        exit(1);
    })
}

/// GET http://127.0.0.1:<port>/_matrix/client/versions and accept status 200
/// with a `"versions"` field in the body, as the old readiness probe did.
fn http_ready(port: &str) -> bool {
    let Ok(mut addrs) = format!("127.0.0.1:{port}").to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "GET /_matrix/client/versions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: */*\r\nUser-Agent: indigo-test-homeserver-start/1\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut raw = Vec::new();
    let _ = stream.take(65536).read_to_end(&mut raw);
    let Ok(parsed) = crate::tlshttp::parse_response(&raw, true) else {
        return false;
    };
    if parsed.status != 200 {
        return false;
    }
    parsed.body.windows(10).any(|w| w == b"\"versions\"")
}

extern "C" {
    #[link_name = "umask"]
    fn libc_umask(mask: u32) -> u32;
}

struct Ctx {
    state: PathBuf,
}

impl Ctx {
    fn stop_now(&self) {
        stop_state(&self.state, false, true);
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
    let base = state
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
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
        let takes_value = matches!(
            a,
            "--implementation" | "-i" | "--name" | "--http-port" | "--tls-port" | "--state-dir"
        );
        if takes_value {
            // bash: VAR="${2:-}"; shift 2. With no value left, bash 3.2's shift
            // fails and `set -e` ends the script silently with status 1.
            let Some(v) = args.get(i + 1).cloned() else {
                exit(1)
            };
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
        "homeserver".into(),
        "prepare".into(),
        // prepare's own child handles state-dir guard/ordering exactly as before.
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
    match Command::new(xtask_exe()).args(&prep).status() {
        Ok(s) if s.success() => {}
        Ok(s) => exit(exit_code_of(s)),
        Err(_) => exit(127),
    }
    if prepare_only {
        println!("homeserver: prepared only (no server started): {sd}");
        exit(0);
    }

    let ctx = Ctx {
        state: state.clone(),
    };

    // Refuse to double-start if a recorded process is still alive. Invalid or
    // symlinked pidfiles fail closed instead of reaching kill.
    for pidfile in ["server.pid", "tls-proxy.pid"] {
        let pf = state.join(pidfile);
        match read_pidfile(&pf) {
            Ok(pid) if kill0(pid) => {
                eprintln!(
                    "test-homeserver-start: process {pid} ({}) is still running; stop it first",
                    lossy(&pf)
                );
                exit(1);
            }
            Ok(_) => {}
            Err(PidFileError::Missing) => {}
            Err(e) => {
                eprintln!(
                    "test-homeserver-start: invalid pidfile {}: {}",
                    lossy(&pf),
                    e.as_str()
                );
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
        } else if test_x(&state.join("venv/bin/synapse_homeserver"))
            && state.join("venv/bin/synapse_homeserver").is_file()
        {
            server_bin = lossy(&state.join("venv/bin/synapse_homeserver"));
        } else if let Some(p) = command_v("synapse_homeserver") {
            server_bin = lossy(&p);
        } else {
            eprintln!("test-homeserver-start: synapse_homeserver not found.");
            eprintln!("  Set SYNAPSE_BIN=/path/to/synapse_homeserver, or install it at {sd}/venv/bin/synapse_homeserver.");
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
            eprintln!(
                "test-homeserver-start: conduit binary not found; set CONDUIT_BIN=/path/to/conduit"
            );
            exit(1);
        }
        log_file = state.join("conduit.log");
    }

    let docker_image = nonempty_env("TEST_HOMESERVER_DOCKER_IMAGE")
        .unwrap_or_else(|| DEFAULT_SYNAPSE_IMAGE.to_string());
    let mut docker_name = String::new();
    if docker {
        if command_v("docker").is_none() {
            eprintln!("test-homeserver-start: docker client not found");
            exit(1);
        }
        if !quiet(Command::new("docker").arg("info")) {
            eprintln!("test-homeserver-start: docker daemon is not running; start Docker or set SYNAPSE_BIN");
            exit(1);
        }
        if !quiet(Command::new("docker").args(["image", "inspect", &docker_image])) {
            let pip_log = state.join("pip.log");
            eprintln!("test-homeserver: pulling {docker_image}");
            if !run_logged(
                Command::new("docker").args(["pull", &docker_image]),
                &pip_log,
            ) {
                eprintln!(
                    "test-homeserver-start: docker pull {docker_image} failed; see {}",
                    lossy(&pip_log)
                );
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
        let cfg = if imp == "synapse" {
            "homeserver.yaml"
        } else {
            "conduit.toml"
        };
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
        if http_ready(&http_port) {
            ready = true;
            break;
        }
        let server_alive = match read_pidfile(&server_pid_path) {
            Ok(pid) => kill0(pid),
            Err(_) => false,
        };
        if !server_alive {
            eprintln!(
                "test-homeserver-start: homeserver exited during startup; see {}",
                lossy(&log_file)
            );
            ctx.fail_with(1);
        }
        sleep(Duration::from_secs(1));
        n += 1;
    }
    if !ready {
        eprintln!(
            "test-homeserver-start: homeserver not ready within 90s; see {}",
            lossy(&log_file)
        );
        ctx.fail_with(1);
    }

    // TLS terminator in front of the loopback HTTP listener (a background
    // xtask Rust subprocess).
    let mut proxy = Command::new(xtask_exe());
    proxy
        .args([
            "homeserver",
            "tls-proxy",
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            &tls_port,
        ])
        .args([
            "--upstream-host",
            "127.0.0.1",
            "--upstream-port",
            &http_port,
        ])
        .arg("--cert")
        .arg(state.join("server.pem"))
        .arg("--key")
        .arg(state.join("server-key.pem"))
        .args(["--server-name", &name]);
    write_pid(
        &state.join("tls-proxy.pid"),
        spawn_logged(&mut proxy, &state.join("tls-proxy.log")),
    );
    sleep(Duration::from_secs(1));

    // Register the ephemeral throwaway account (values stay in credentials.json).
    match Command::new(xtask_exe())
        .args(["homeserver", "register", "--state-dir"])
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
    match Command::new(xtask_exe())
        .args(["homeserver", "check", "--state-dir"])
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
    println!(
        "ca_cert (for VIOLET_SSL_CERTS): {}",
        lossy(&state.join("ca.pem"))
    );
    println!(
        "credentials_file: {} (mode 0600; values never printed)",
        lossy(&state.join("credentials.json"))
    );
    println!("stop: cargo xtask homeserver stop --state-dir {sd} [--purge]");
    exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_synapse_image_is_digest_pinned() {
        let (name, digest) = DEFAULT_SYNAPSE_IMAGE
            .split_once("@sha256:")
            .expect("default Synapse image must carry an immutable digest");
        assert_eq!(name, "ghcr.io/element-hq/synapse:v1.167.1");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!DEFAULT_SYNAPSE_IMAGE.ends_with(":latest"));
    }
}

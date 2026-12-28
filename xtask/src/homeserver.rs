//! Test-homeserver teardown (`cargo xtask homeserver stop`).

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use crate::pidfile::{read_pidfile, PidFileError};
use crate::{fail, repo_root};

fn lossy(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Lexically normalises . and .. (without resolving symlinks).
fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// os.path.realpath(p): resolves symlinks in the existing prefix and keeps
/// the missing tail, normalising . and .. on the way.
pub fn realpath_nonstrict(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|e| fail(&format!("getcwd: {e}")))
            .join(p)
    };
    let abs = lexical(&abs);
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = abs.clone();
    loop {
        if let Ok(real) = fs::canonicalize(&cur) {
            let mut out = real;
            for t in tail.iter().rev() {
                out.push(t);
            }
            return lexical(&out);
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                cur = parent.to_path_buf();
            }
            _ => return abs,
        }
    }
}

/// Resolve `state` and check it is strictly under `<root>/build`. Returns the
/// resolved state directory, or the resolved build directory on rejection.
pub(crate) fn state_dir_under_build(root: &Path, state: &Path) -> Result<PathBuf, PathBuf> {
    let root_r = realpath_nonstrict(root);
    let target = realpath_nonstrict(state);
    let build = root_r.join("build");
    if target == build || !target.starts_with(&build) {
        Err(build)
    } else {
        Ok(target)
    }
}

/// The state-dir guard shared by start and stop: the resolved state dir must
/// be strictly under <root>/build. Returns the resolved dir or exits 2.
pub fn guard_state_dir(root: &Path, state: &Path, prog: &str) -> PathBuf {
    match state_dir_under_build(root, state) {
        Ok(target) => target,
        Err(build) => {
            eprintln!("{prog}: state dir must be under {}", lossy(&build));
            exit(2);
        }
    }
}

pub const STOP_HELP: &str = "Stop the throwaway test homeserver and its TLS proxy started by\n`cargo xtask homeserver start`. With --purge, delete the state directory\n(ephemeral credentials, database, certificates, logs); only paths under the\nrepo's ignored build/ directory can be removed.\n\n  cargo xtask homeserver stop [--state-dir build/tmp/test-homeserver] [--purge]\n";

fn kill_cmd(sig: &str, pid: i32) -> bool {
    // Defense in depth: never signal pid 0/1 or a negative pid.
    if pid <= 1 {
        return false;
    }
    Command::new("kill")
        .arg(sig)
        .arg(pid.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Reads a non-pid file the way pid="$(cat file)" does: trailing newlines stripped.
fn read_line(path: &Path) -> String {
    let mut s = fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    while s.ends_with('\n') {
        s.pop();
    }
    s
}

/// Stop the process recorded in `pidfile`, if any. Invalid or symlinked
/// pidfiles return a typed error and are never passed to `kill`.
pub fn stop_pidfile(pidfile: &Path) -> Result<(), PidFileError> {
    let pid = match read_pidfile(pidfile) {
        Ok(pid) => pid,
        Err(PidFileError::Missing) => return Ok(()),
        Err(e) => return Err(e),
    };
    if kill_cmd("-0", pid) {
        kill_cmd("-TERM", pid);
        let mut n = 0;
        while n < 50 && kill_cmd("-0", pid) {
            sleep(Duration::from_millis(200));
            n += 1;
        }
        if kill_cmd("-0", pid) {
            kill_cmd("-KILL", pid);
        }
    }
    let _ = fs::remove_file(pidfile);
    Ok(())
}

pub fn which(name: &str) -> bool {
    env::var_os("PATH")
        .map(|p| env::split_paths(&p).any(|d| d.join(name).is_file()))
        .unwrap_or(false)
}

/// Stop the proxy and homeserver recorded in `state`, optionally purging the
/// state directory. `quiet` suppresses summary output (used by start's error
/// cleanup path).
pub(crate) fn stop_state(state: &Path, purge: bool, quiet: bool) {
    let sd = lossy(state);
    if !state.is_dir() {
        if !quiet {
            println!("homeserver: no state directory at {sd}");
        }
        return;
    }

    // Stop the proxy first, then the homeserver. Never pass an invalid or
    // symlinked pidfile to kill; report its static error code instead.
    if let Err(e) = stop_pidfile(&state.join("tls-proxy.pid")) {
        eprintln!("homeserver: refusing invalid tls-proxy.pid: {}", e.as_str());
    }
    let dname = state.join("docker.name");
    if dname.is_file() {
        let cname = read_line(&dname);
        if !cname.is_empty() && which("docker") {
            let _ = Command::new("docker")
                .args(["stop", "-t", "10", &cname])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_file(&dname);
    }
    for name in ["server.pid", "synapse.pid", "conduit.pid"] {
        if let Err(e) = stop_pidfile(&state.join(name)) {
            eprintln!("homeserver: refusing invalid {name}: {}", e.as_str());
        }
    }

    if !quiet {
        println!("homeserver: stopped ({sd})");
    }
    if purge {
        let _ = fs::remove_dir_all(state);
        if !quiet {
            println!("homeserver: purged ({sd})");
        }
    }
}

/// Parsed `homeserver stop` request. `homeserver_stop` maps each outcome to
/// its exit status/output, keeping the bash-era routing identical.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StopAction {
    Run {
        state_dir: Option<PathBuf>,
        purge: bool,
    },
    Help,
    MissingValue,
    Unknown(String),
}

pub(crate) fn parse_stop_args(args: &[String]) -> StopAction {
    let mut state_dir: Option<PathBuf> = None;
    let mut purge = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                // bash: STATE_DIR="${2:-}"; shift 2. With no value left, bash 3.2's
                // shift fails and `set -e` ends the script silently with status 1.
                let Some(v) = args.get(i + 1) else {
                    return StopAction::MissingValue;
                };
                state_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--purge" => {
                purge = true;
                i += 1;
            }
            "-h" | "--help" => return StopAction::Help,
            other => return StopAction::Unknown(other.to_string()),
        }
    }
    StopAction::Run { state_dir, purge }
}

pub fn homeserver_stop(args: &[String]) {
    let root = repo_root();
    match parse_stop_args(args) {
        StopAction::Help => {
            print!("{STOP_HELP}");
            exit(0);
        }
        StopAction::MissingValue => exit(1),
        StopAction::Unknown(other) => {
            eprintln!("test-homeserver-stop: unknown argument: {other}");
            exit(2);
        }
        StopAction::Run { state_dir, purge } => {
            let state_dir = state_dir.unwrap_or_else(|| root.join("build/tmp/test-homeserver"));
            let state = guard_state_dir(&root, &state_dir, "test-homeserver-stop");
            stop_state(&state, purge, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{ServerConfig, ServerConnection};

    use crate::fsutil;
    use crate::prepare;
    use crate::tlshttp;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!(
            "indigo-homeserver-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fsutil::create_dir_all_700(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn stop_arg_parsing_routes_defaults_options_help_and_errors() {
        assert_eq!(
            parse_stop_args(&strings(&[])),
            StopAction::Run {
                state_dir: None,
                purge: false
            }
        );
        assert_eq!(
            parse_stop_args(&strings(&["--state-dir", "build/tmp/x"])),
            StopAction::Run {
                state_dir: Some(PathBuf::from("build/tmp/x")),
                purge: false
            }
        );
        assert_eq!(
            parse_stop_args(&strings(&["--purge"])),
            StopAction::Run {
                state_dir: None,
                purge: true
            }
        );
        assert_eq!(
            parse_stop_args(&strings(&["--state-dir", "build/tmp/x", "--purge"])),
            StopAction::Run {
                state_dir: Some(PathBuf::from("build/tmp/x")),
                purge: true
            }
        );
        assert_eq!(
            parse_stop_args(&strings(&["--purge", "--state-dir", "build/tmp/x"])),
            StopAction::Run {
                state_dir: Some(PathBuf::from("build/tmp/x")),
                purge: true
            }
        );
        assert_eq!(parse_stop_args(&strings(&["-h"])), StopAction::Help);
        assert_eq!(parse_stop_args(&strings(&["--help"])), StopAction::Help);
        assert_eq!(
            parse_stop_args(&strings(&["--purge", "--state-dir", "x", "--help"])),
            StopAction::Help
        );
        assert_eq!(
            parse_stop_args(&strings(&["--state-dir"])),
            StopAction::MissingValue
        );
        assert_eq!(
            parse_stop_args(&strings(&["--purge", "--state-dir"])),
            StopAction::MissingValue
        );
        assert_eq!(
            parse_stop_args(&strings(&["--bogus"])),
            StopAction::Unknown("--bogus".to_string())
        );
        assert_eq!(
            parse_stop_args(&strings(&["--purge", "extra"])),
            StopAction::Unknown("extra".to_string())
        );
        // `--state-dir` consumes the next token even if it looks like a flag
        // (bash `shift 2` parity).
        assert_eq!(
            parse_stop_args(&strings(&["--state-dir", "--help"])),
            StopAction::Run {
                state_dir: Some(PathBuf::from("--help")),
                purge: false
            }
        );
    }

    #[test]
    fn realpath_nonstrict_normalises_lexical_and_symlink_prefixes() {
        let base = unique_temp_dir("realpath");
        fsutil::create_dir_all_700(&base.join("build/tmp")).unwrap();
        let resolved_root = realpath_nonstrict(&base);
        let state = base.join("build/./tmp/../tmp/state");
        assert_eq!(
            resolved_root.join("build/tmp/state"),
            realpath_nonstrict(&state)
        );

        let link = base.join("link");
        std::os::unix::fs::symlink(base.join("build/tmp"), &link).unwrap();
        assert_eq!(
            resolved_root.join("build/tmp/x"),
            realpath_nonstrict(&link.join("x"))
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn state_dir_guard_requires_strict_descendant_of_build() {
        let base = unique_temp_dir("guard");
        let ok_dir = base.join("build/tmp/ok");
        fsutil::create_dir_all_700(&ok_dir).unwrap();
        let root = realpath_nonstrict(&base);
        let expected_build = root.join("build");

        assert_eq!(
            state_dir_under_build(&base, &ok_dir),
            Ok(root.join("build/tmp/ok"))
        );
        assert_eq!(
            state_dir_under_build(&base, &base),
            Err(expected_build.clone())
        );
        assert_eq!(
            state_dir_under_build(&base, &base.join("build")),
            Err(expected_build.clone())
        );
        assert_eq!(
            state_dir_under_build(&base, &base.join("build-evil/tmp")),
            Err(expected_build.clone())
        );
        assert_eq!(
            state_dir_under_build(&base, &base.join("build/tmp/../../outside")),
            Err(expected_build.clone())
        );
        assert_eq!(
            state_dir_under_build(&base, &base.join("tmp/elsewhere")),
            Err(expected_build.clone())
        );

        // A symlink inside build that points outside is rejected after
        // resolution; one that stays inside build is accepted.
        let outside = base.join("outside");
        fsutil::create_dir_700(&outside).unwrap();
        let escape = base.join("build/escape");
        std::os::unix::fs::symlink(&outside, &escape).unwrap();
        assert_eq!(state_dir_under_build(&base, &escape), Err(expected_build));

        let alias = base.join("build/tmp/alias");
        std::os::unix::fs::symlink(&ok_dir, &alias).unwrap();
        assert_eq!(
            state_dir_under_build(&base, &alias),
            Ok(realpath_nonstrict(&ok_dir))
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn read_line_strips_only_trailing_newlines() {
        let base = unique_temp_dir("readline");
        let p = base.join("docker.name");
        fs::write(&p, b"indigo-test-hs\n\n").unwrap();
        assert_eq!(read_line(&p), "indigo-test-hs");
        fs::write(&p, b"  spaced  \n").unwrap();
        assert_eq!(read_line(&p), "  spaced  ");
        assert_eq!(read_line(&base.join("missing")), "");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stop_pidfile_handles_missing_invalid_symlink_and_stale_processes() {
        let base = unique_temp_dir("stop-pidfile");
        assert_eq!(stop_pidfile(&base.join("missing.pid")), Ok(()));

        let invalid = [
            ("zero.pid", "0\n", PidFileError::NotPositive),
            ("one.pid", "1\n", PidFileError::NotPositive),
            ("negative.pid", "-42\n", PidFileError::Negative),
            ("garbage.pid", "not-a-pid\n", PidFileError::NonNumeric),
        ];
        for (name, content, expected) in invalid {
            let p = base.join(name);
            fs::write(&p, content).unwrap();
            assert_eq!(stop_pidfile(&p), Err(expected), "{name}");
            assert!(p.exists(), "{name} must be left untouched");
        }

        let target_file = base.join("target.txt");
        fs::write(&target_file, b"2147483647\n").unwrap();
        let link = base.join("link.pid");
        std::os::unix::fs::symlink(&target_file, &link).unwrap();
        assert_eq!(stop_pidfile(&link), Err(PidFileError::Symlink));
        assert!(target_file.exists());

        let dir = base.join("dir.pid");
        fsutil::create_dir_700(&dir).unwrap();
        assert_eq!(stop_pidfile(&dir), Err(PidFileError::NotRegularFile));

        // A valid pidfile for a non-existent process is cleaned up without
        // signaling anything (2^31-1 exceeds every real pid).
        let stale = base.join("stale.pid");
        fs::write(&stale, b"2147483647\n").unwrap();
        assert_eq!(stop_pidfile(&stale), Ok(()));
        assert!(!stale.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stop_state_refuses_symlinked_pidfiles_and_purges_only_when_asked() {
        let base = unique_temp_dir("stop-state");
        let state = base.join("state");
        fsutil::create_dir_all_700(&state).unwrap();

        let target = base.join("keep.txt");
        fs::write(&target, b"keep").unwrap();
        let link = state.join("tls-proxy.pid");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        fs::write(state.join("server.pid"), b"0\n").unwrap();
        fs::write(state.join("synapse.pid"), b"2147483647\n").unwrap();

        stop_state(&state, false, true);
        assert!(state.is_dir());
        assert!(target.exists());
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(state.join("server.pid")).unwrap(), "0\n");
        assert!(!state.join("synapse.pid").exists());

        stop_state(&state, true, true);
        assert!(!state.exists());
        stop_state(&base.join("does-not-exist"), true, true);
        let _ = fs::remove_dir_all(&base);
    }

    fn request_complete(plain: &[u8]) -> bool {
        let Some(header_end) = plain.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let body_start = header_end + 4;
        let headers = String::from_utf8_lossy(&plain[..header_end]);
        let mut content_length = 0usize;
        for line in headers.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        plain.len() >= body_start + content_length
    }

    /// Minimal request router for the TLS fixture: validates the request line,
    /// Host header and JSON body, then returns a bounded JSON response.
    fn route_fixture_request(plain: &[u8]) -> String {
        let text = String::from_utf8_lossy(plain).into_owned();
        let header_end = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(text.len());
        let head = &text[..header_end];
        let body = &text[header_end..];
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split(' ');
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let mut host = "";
        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("host") {
                    host = v.trim();
                }
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let body = if body.len() >= content_length {
            &body[..content_length]
        } else {
            body
        };
        let (status, reason, payload) = match (method, path, host) {
            ("GET", "/_matrix/client/versions", "localhost") => {
                (200, "OK", r#"{"versions":["v1.11"]}"#)
            }
            ("POST", "/_matrix/client/v3/login", "localhost")
                if body == r#"{"type":"m.login.password"}"# =>
            {
                (
                    200,
                    "OK",
                    r#"{"user_id":"@test:localhost","access_token":"test-token"}"#,
                )
            }
            (_, "/_missing", _) => (404, "Not Found", r#"{"errcode":"M_UNRECOGNIZED"}"#),
            _ => (400, "Bad Request", r#"{"errcode":"M_UNRECOGNIZED"}"#),
        };
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    }

    fn serve_fixture_conn(mut sock: TcpStream, cfg: Arc<ServerConfig>) {
        // Accepted sockets can inherit O_NONBLOCK from the listener (macOS);
        // the fixture uses blocking handshake/read with timeouts.
        let _ = sock.set_nonblocking(false);
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
        let Ok(mut conn) = ServerConnection::new(cfg) else {
            return;
        };
        let mut plain = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
                continue;
            }
            loop {
                match conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => plain.extend_from_slice(&buf[..n]),
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        break
                    }
                    Err(_) => break,
                }
            }
            if request_complete(&plain) {
                break;
            }
            match conn.read_tls(&mut sock) {
                Ok(0) => break,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if conn.is_handshaking() {
            return;
        }
        let response = route_fixture_request(&plain);
        if conn.writer().write_all(response.as_bytes()).is_err() {
            return;
        }
        conn.send_close_notify();
        while conn.wants_write() {
            if conn.write_tls(&mut sock).is_err() {
                break;
            }
        }
        let _ = sock.shutdown(Shutdown::Both);
    }

    fn spawn_tls_fixture(
        cert_pem: &Path,
        key_pem: &Path,
    ) -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem)
            .expect("read server cert")
            .filter_map(|c| c.ok())
            .collect();
        let key = PrivateKeyDer::from_pem_file(key_pem).expect("read server key");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("default TLS versions")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server certificate"),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fixture listener");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let cfg = Arc::clone(&cfg);
                        thread::spawn(move || serve_fixture_conn(sock, cfg));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
        });
        (port, stop, handle)
    }

    #[test]
    fn tls_fixture_requests_route_and_untrusted_ca_or_hostname_fails() {
        if !which("openssl") {
            eprintln!("skipping TLS fixture test: openssl is not installed");
            return;
        }
        let base = unique_temp_dir("tls-fixture");
        let trusted_dir = base.join("trusted");
        let untrusted_dir = base.join("untrusted");
        fsutil::create_dir_700(&trusted_dir).unwrap();
        fsutil::create_dir_700(&untrusted_dir).unwrap();
        let (ca_pem, server_pem, server_key) =
            prepare::make_certificates(&trusted_dir, "localhost", "Indigo homeserver test CA");
        let (untrusted_ca, _, _) =
            prepare::make_certificates(&untrusted_dir, "localhost", "Indigo untrusted CA");
        assert!(ca_pem.is_file());
        assert!(server_pem.is_file());
        assert!(server_key.is_file());

        let cfg = tlshttp::client_config(ca_pem.to_str().unwrap()).expect("trusted CA loads");
        let untrusted_cfg =
            tlshttp::client_config(untrusted_ca.to_str().unwrap()).expect("untrusted CA loads");

        let missing_ca = base.join("missing.pem");
        assert!(tlshttp::client_config(missing_ca.to_str().unwrap()).is_err());
        let empty_ca = base.join("empty.pem");
        fs::write(&empty_ca, b"").unwrap();
        assert!(tlshttp::client_config(empty_ca.to_str().unwrap()).is_err());
        let garbage_ca = base.join("garbage.pem");
        fs::write(&garbage_ca, b"not a certificate").unwrap();
        assert!(tlshttp::client_config(garbage_ca.to_str().unwrap()).is_err());

        let (port, stop, handle) = spawn_tls_fixture(&server_pem, &server_key);
        let ua = "indigo-homeserver-test/1";

        let versions = tlshttp::request(
            &cfg,
            "127.0.0.1",
            port,
            "localhost",
            "GET",
            "/_matrix/client/versions",
            None,
            &[],
            ua,
            5.0,
        )
        .expect("trusted GET over generated TLS cert");
        assert_eq!(versions.status, 200);
        assert_eq!(versions.content_type, "application/json");
        assert!(versions.tls_version.starts_with("TLSv1."));
        let doc: serde_json::Value = serde_json::from_slice(&versions.body).unwrap();
        assert!(doc.get("versions").is_some());

        let login_body = br#"{"type":"m.login.password"}"#;
        let login = tlshttp::request(
            &cfg,
            "127.0.0.1",
            port,
            "localhost",
            "POST",
            "/_matrix/client/v3/login",
            Some(login_body),
            &[("X-Test-Trace", "1".to_string())],
            ua,
            5.0,
        )
        .expect("trusted POST over generated TLS cert");
        assert_eq!(login.status, 200);
        let doc: serde_json::Value = serde_json::from_slice(&login.body).unwrap();
        assert_eq!(doc["user_id"], "@test:localhost");

        let unknown_route = tlshttp::request(
            &cfg,
            "127.0.0.1",
            port,
            "localhost",
            "GET",
            "/_missing",
            None,
            &[],
            ua,
            5.0,
        )
        .expect("404 response still parses");
        assert_eq!(unknown_route.status, 404);

        // A CA generated separately is not trusted: the handshake must fail
        // closed for the unknown issuer, not accept or downgrade.
        let untrusted_err = match tlshttp::request(
            &untrusted_cfg,
            "127.0.0.1",
            port,
            "localhost",
            "GET",
            "/_matrix/client/versions",
            None,
            &[],
            ua,
            5.0,
        ) {
            Ok(_) => panic!("untrusted CA must not be accepted"),
            Err(err) => err,
        };
        assert!(
            untrusted_err.to_lowercase().contains("certificate"),
            "unexpected untrusted-CA error: {untrusted_err}"
        );

        // The generated cert only covers SAN DNS:localhost; a different SNI
        // must fail hostname verification even with the trusted CA.
        let host_err = match tlshttp::request(
            &cfg,
            "127.0.0.1",
            port,
            "wrong.example",
            "GET",
            "/_matrix/client/versions",
            None,
            &[],
            ua,
            5.0,
        ) {
            Ok(_) => panic!("hostname mismatch must not be accepted"),
            Err(err) => err,
        };
        assert!(
            host_err.to_lowercase().contains("certificate"),
            "unexpected hostname-mismatch error: {host_err}"
        );

        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&base);
    }
}

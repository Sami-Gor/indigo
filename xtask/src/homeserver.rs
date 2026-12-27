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

/// The state-dir guard shared by start and stop: the resolved state dir must
/// be strictly under <root>/build. Returns the resolved dir or exits 2.
pub fn guard_state_dir(root: &Path, state: &Path, prog: &str) -> PathBuf {
    let root_r = realpath_nonstrict(root);
    let target = realpath_nonstrict(state);
    let build = root_r.join("build");
    if target == build || !target.starts_with(&build) {
        eprintln!("{prog}: state dir must be under {}", lossy(&build));
        exit(2);
    }
    target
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

pub fn homeserver_stop(args: &[String]) {
    let root = repo_root();
    let mut state_dir = root.join("build/tmp/test-homeserver");
    let mut purge = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                // bash: STATE_DIR="${2:-}"; shift 2. With no value left, bash 3.2's
                // shift fails and `set -e` ends the script silently with status 1.
                let Some(v) = args.get(i + 1) else { exit(1) };
                state_dir = PathBuf::from(v);
                i += 2;
            }
            "--purge" => {
                purge = true;
                i += 1;
            }
            "-h" | "--help" => {
                print!("{STOP_HELP}");
                exit(0);
            }
            other => {
                eprintln!("test-homeserver-stop: unknown argument: {other}");
                exit(2);
            }
        }
    }
    let state = guard_state_dir(&root, &state_dir, "test-homeserver-stop");
    stop_state(&state, purge, false);
}

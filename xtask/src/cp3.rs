//! Stage 2 CP3 host protocol check (`cargo xtask homeserver cp3-protocol`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;

use serde_json::Value;

use crate::tlshttp;

const USAGE: &str = "usage: cargo xtask homeserver cp3-protocol [-h] --state-dir STATE_DIR\n                                       [--timeout TIMEOUT]";

const HELP: &str = "usage: cargo xtask homeserver cp3-protocol [-h] --state-dir STATE_DIR\n                                       [--timeout TIMEOUT]\n\nStage 2 CP3 host protocol check against the local throwaway test homeserver.\n\nUses the throwaway credentials from <state>/test-config.json over TLS (SNI +\nhostname verification against the generated ca.pem), reaching the same proxy\nname the guest uses (127.0.0.1:<tls-port>):\n\n  1. POST /_matrix/client/v3/login            (password login -> user_id,\n                                               device_id, access_token)\n  2. GET  /_matrix/client/v3/account/whoami   (token login / validation:\n                                               same user_id and device_id)\n\nPrints only statuses and booleans; never prints the password, access token,\nresponse body, or request headers.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --state-dir STATE_DIR\n  --timeout TIMEOUT\n";

const UA: &str = "indigo-test-homeserver-cp3/1";

pub(crate) fn arg_error_for(prog: &str, usage: &str, msg: &str) -> ! {
    eprintln!("{usage}");
    eprintln!("{prog}: error: {msg}");
    exit(2)
}

fn fail(msg: &str) -> ! {
    eprintln!("cp3-protocol: failed: {msg}");
    exit(1)
}

fn uncaught(kind: &str, msg: &str) -> ! {
    eprintln!("{kind}: {msg}");
    exit(1)
}

pub(crate) fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

/// Python: doc.get(k) or "" -- only a non-empty string is kept as is.
pub(crate) fn or_empty_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(x) if truthy(Some(x)) => py_str(x),
        _ => String::new(),
    }
}

pub(crate) fn key<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k)
        .unwrap_or_else(|| uncaught("KeyError", &format!("'{k}'")))
}

/// Shared argparse subset for --state-dir (required) and --timeout.
pub(crate) fn parse_state_timeout(
    args: &[String],
    prog: &str,
    usage: &str,
    help: &str,
    default_timeout: f64,
) -> (String, f64) {
    let err = |m: &str| -> ! { arg_error_for(prog, usage, m) };
    let mut state_dir: Option<String> = None;
    let mut timeout = default_timeout;
    let mut i = 0;
    let mut unrecognized: Vec<String> = Vec::new();
    while i < args.len() {
        let a = args[i].clone();
        if a == "-h" || a == "--help" {
            print!("{help}");
            exit(0);
        }
        let (opt, inline) = match a.split_once('=') {
            Some((o, v)) if o.starts_with("--") => (o.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        if matches!(opt.as_str(), "--state-dir" | "--timeout") {
            let v = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match args.get(i) {
                        Some(v)
                            if !(v.starts_with('-')
                                && v.len() > 1
                                && v[1..].parse::<f64>().is_err()) =>
                        {
                            v.clone()
                        }
                        _ => err(&format!("argument {opt}: expected one argument")),
                    }
                }
            };
            if opt == "--state-dir" {
                state_dir = Some(v);
            } else {
                timeout = v.trim().parse::<f64>().unwrap_or_else(|_| {
                    err(&format!("argument --timeout: invalid float value: '{v}'"))
                });
            }
            i += 1;
            continue;
        }
        unrecognized.push(a);
        i += 1;
    }
    if state_dir.is_none() {
        err("the following arguments are required: --state-dir");
    }
    if !unrecognized.is_empty() {
        err(&format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        ));
    }
    (state_dir.unwrap(), timeout)
}

/// Reads test-config.json and credentials.json; failures are reported the way
/// the scripts' except (OSError, ValueError) reports them.
pub(crate) fn load_state(state: &Path, prefix: &str) -> (Value, Value) {
    let read_json = |name: &str| -> Result<Value, String> {
        let p = state.join(name);
        let b =
            fs::read(&p).map_err(|e| format!("{}: '{}'", tlshttp::errno_text(&e), p.display()))?;
        let s = std::str::from_utf8(&b).map_err(|e| format!("'{e}'"))?;
        serde_json::from_str(s).map_err(|e| e.to_string())
    };
    let failp = |m: String| -> ! {
        eprintln!("{prefix}: failed: {m}");
        exit(1)
    };
    let cfg = read_json("test-config.json").unwrap_or_else(|e| {
        failp(format!(
            "cannot read test-config.json/credentials.json: {e}"
        ))
    });
    let creds = read_json("credentials.json").unwrap_or_else(|e| {
        failp(format!(
            "cannot read test-config.json/credentials.json: {e}"
        ))
    });
    (cfg, creds)
}

pub(crate) fn tls_port_of(creds: &Value) -> u16 {
    match key(creds, "tls_port") {
        Value::Number(n) => n.as_f64().unwrap_or(0.0) as i64 as u16,
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .unwrap_or_else(|_| uncaught("ValueError", "invalid literal for int()"))
            as u16,
        _ => uncaught("TypeError", "int() argument error"),
    }
}

pub(crate) fn ca_of(creds: &Value, state: &Path) -> String {
    match creds.get("ca_cert") {
        Some(v) if truthy(Some(v)) => py_str(v),
        _ => state.join("ca.pem").to_string_lossy().into_owned(),
    }
}

/// The Python exception class name for a failed TLS request, as type(exc).__name__.
pub(crate) fn exc_name(e: &str) -> &'static str {
    if e.contains("[Errno 61]") || e.contains("Connection refused") {
        "ConnectionRefusedError"
    } else if e.contains("[Errno 60]") || e.contains("timed out") {
        "TimeoutError"
    } else if e.contains("[Errno 54]") || e.contains("reset by peer") {
        "ConnectionResetError"
    } else if e.contains("certificate")
        || e.contains("tls")
        || e.contains("TLS")
        || e.contains("handshake")
        || e.contains("alert")
        || e.contains("peer closed")
    {
        "SSLError"
    } else {
        "OSError"
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn request(
    cfg: &std::sync::Arc<rustls::ClientConfig>,
    port: u16,
    server_name: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    token: Option<&str>,
    ua: &str,
    timeout: f64,
) -> Result<tlshttp::Response, String> {
    let payload = body.map(|b| serde_json::to_string(b).unwrap_or_default().into_bytes());
    let extra: Vec<(&str, String)> = match token {
        Some(t) if !t.is_empty() => vec![("Authorization", format!("Bearer {t}"))],
        _ => vec![],
    };
    tlshttp::request(
        cfg,
        "127.0.0.1",
        port,
        server_name,
        method,
        path,
        payload.as_deref(),
        &extra,
        ua,
        timeout,
    )
}

pub(crate) fn parse_or_die(data: &[u8], msg: &str, prefix: &str) -> Value {
    let parsed = std::str::from_utf8(data)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    match parsed {
        Some(v) => v,
        None => {
            eprintln!("{prefix}: failed: {msg}");
            exit(1)
        }
    }
}

pub fn cp3_protocol(args: &[String]) {
    let (state_dir, timeout) = parse_state_timeout(
        args,
        "cargo xtask homeserver cp3-protocol",
        USAGE,
        HELP,
        10.0,
    );
    let state = PathBuf::from(state_dir);
    let (cfgj, creds) = load_state(&state, "cp3-protocol");
    let server_name = py_str(key(&cfgj, "hostname"));
    let tls_port = tls_port_of(&creds);
    let ca_cert = ca_of(&creds, &state);
    if server_name.contains("matrix.org") || server_name == "localhost" {
        fail("forbidden server name");
    }
    let cfg = match tlshttp::client_config(&ca_cert) {
        Ok(c) => c,
        Err(e) => fail(&format!("cannot load CA {ca_cert}: {e}")),
    };

    // 1. Password login (same body shape indigo-core builds).
    let login = serde_json::json!({
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": key(&cfgj, "username").clone()},
        "password": key(&cfgj, "password").clone(),
        "initial_device_display_name": "indigo-cp3-protocol",
    });
    let r = match request(
        &cfg,
        tls_port,
        &server_name,
        "POST",
        "/_matrix/client/v3/login",
        Some(&login),
        None,
        UA,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => fail(&format!("TLS login failed: {}", exc_name(&e))),
    };
    if r.status != 200 {
        fail(&format!("password login status={}", r.status));
    }
    let doc = parse_or_die(&r.body, "login response was not JSON", "cp3-protocol");
    let token = or_empty_str(doc.get("access_token"));
    let user_id = or_empty_str(doc.get("user_id"));
    let device_id = or_empty_str(doc.get("device_id"));
    if token.is_empty() || user_id.is_empty() || device_id.is_empty() {
        fail("login response missing user_id/device_id/access_token");
    }
    println!(
        "cp3-protocol: password_login status=200 tls={} user_id_present=true device_id_present=true token_redacted=true",
        r.tls_version
    );

    // 2. Token login / validation: whoami with the bearer token.
    let r = match request(
        &cfg,
        tls_port,
        &server_name,
        "GET",
        "/_matrix/client/v3/account/whoami",
        None,
        Some(&token),
        UA,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => fail(&format!("TLS whoami failed: {}", exc_name(&e))),
    };
    if r.status != 200 {
        fail(&format!("whoami status={}", r.status));
    }
    let who = parse_or_die(&r.body, "whoami response was not JSON", "cp3-protocol");
    // who.get("user_id") == user_id, where user_id is a non-empty str.
    let user_match = who.get("user_id").and_then(|u| u.as_str()) == Some(user_id.as_str());
    // who.get("device_id") in (None, device_id)
    let device_match = match who.get("device_id") {
        None | Some(Value::Null) => true,
        Some(d) => d.as_str() == Some(device_id.as_str()),
    };
    if !user_match || !device_match {
        fail(&format!(
            "whoami mismatch user_match={} device_match={}",
            if user_match { "True" } else { "False" },
            if device_match { "True" } else { "False" }
        ));
    }
    println!(
        "cp3-protocol: token_whoami status=200 user_match=true device_match={} token_redacted=true",
        if device_match { "true" } else { "false" }
    );
    exit(0);
}

//! Test-homeserver TLS check (`cargo xtask homeserver check`).

use std::path::{Path, PathBuf};
use std::process::exit;

use serde_json::Value;

use crate::tlshttp;

const USAGE: &str =
    "usage: cargo xtask homeserver check [-h] --state-dir STATE_DIR [--timeout TIMEOUT]";

const HELP: &str = "usage: cargo xtask homeserver check [-h] --state-dir STATE_DIR [--timeout TIMEOUT]\n\nVerify the local test homeserver over TLS as the guest name would reach it.\n\nConnects to 127.0.0.1:<tls-port> (the same target VIOLET_NET_HOSTS maps the\nchosen server name to), performs the TLS handshake with SNI and hostname\nverification for <server-name> against the generated ca.pem, then:\n\n  1. GET  /_matrix/client/versions  (expects 200 and a \"versions\" field)\n  2. POST /_matrix/client/v3/login  (password login with the throwaway account)\n\nPrints only statuses and TLS facts; never prints the password, access token,\nresponse body, or request headers.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --state-dir STATE_DIR\n  --timeout TIMEOUT\n";

fn arg_error(msg: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("cargo xtask homeserver check: error: {msg}");
    exit(2)
}

fn fail(msg: &str) -> ! {
    eprintln!("check: failed: {msg}");
    exit(1)
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

pub fn check(args: &[String]) {
    let mut state_dir: Option<String> = None;
    let mut timeout = 10.0f64;
    let mut i = 0;
    let mut unrecognized: Vec<String> = Vec::new();
    while i < args.len() {
        let a = args[i].clone();
        if a == "-h" || a == "--help" {
            print!("{HELP}");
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
                        _ => arg_error(&format!("argument {opt}: expected one argument")),
                    }
                }
            };
            if opt == "--state-dir" {
                state_dir = Some(v);
            } else {
                timeout = v.trim().parse::<f64>().unwrap_or_else(|_| {
                    arg_error(&format!("argument --timeout: invalid float value: '{v}'"))
                });
            }
            i += 1;
            continue;
        }
        unrecognized.push(a);
        i += 1;
    }
    if state_dir.is_none() {
        arg_error("the following arguments are required: --state-dir");
    }
    if !unrecognized.is_empty() {
        arg_error(&format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        ));
    }

    let state = PathBuf::from(state_dir.unwrap());
    let creds_path = state.join("credentials.json");
    let creds: Value = match std::fs::read(&creds_path) {
        Ok(b) => match serde_json::from_slice(&b) {
            Ok(v) => v,
            Err(e) => fail(&format!("cannot read credentials.json: {e}")),
        },
        Err(e) => fail(&format!(
            "cannot read credentials.json: {}: '{}'",
            tlshttp::errno_text(&e),
            creds_path.display()
        )),
    };
    let server_name = creds
        .get("server_name")
        .map(py_str)
        .unwrap_or_else(|| fail("'server_name'"));
    let tls_port: u16 = creds
        .get("tls_port")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| fail("'tls_port'")) as u16;
    let ca_cert = match creds.get("ca_cert") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => state.join("ca.pem").to_string_lossy().into_owned(),
    };
    let cfg = match tlshttp::client_config(&ca_cert) {
        Ok(c) => c,
        Err(e) => fail(&format!("cannot load CA {ca_cert}: {e}")),
    };
    let ua = "indigo-test-homeserver-check/1";

    let resp = match tlshttp::request(
        &cfg,
        "127.0.0.1",
        tls_port,
        &server_name,
        "GET",
        "/_matrix/client/versions",
        None,
        &[],
        ua,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => fail(&format!(
            "TLS request to {server_name} via 127.0.0.1:{tls_port} failed: {e}"
        )),
    };
    if resp.status != 200 {
        fail(&format!("versions status={}", resp.status));
    }
    let doc: Value = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(_) => fail("versions response was not JSON"),
    };
    if doc.get("versions").is_none() {
        fail("versions response has no 'versions' field");
    }
    println!(
        "check: versions status=200 tls={} server_name={server_name} cert=valid",
        resp.tls_version
    );

    let login = serde_json::json!({
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": creds.get("username").cloned().unwrap_or_else(|| fail("'username'"))},
        "password": creds.get("password").cloned().unwrap_or_else(|| fail("'password'")),
        "device_id": "INDIGO_TEST_CHECK",
        "initial_device_display_name": "Indigo QEMU test check",
    });
    let payload = serde_json::to_vec(&login).unwrap_or_default();
    let resp = match tlshttp::request(
        &cfg,
        "127.0.0.1",
        tls_port,
        &server_name,
        "POST",
        "/_matrix/client/v3/login",
        Some(&payload),
        &[],
        ua,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => fail(&format!("TLS login to {server_name} failed: {e}")),
    };
    if resp.status != 200 {
        let errcode = serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .and_then(|d| d.get("errcode").map(py_str))
            .unwrap_or_else(|| "unknown".into());
        fail(&format!("login status={} errcode={errcode}", resp.status));
    }
    let doc: Value = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(_) => fail("login response was not JSON"),
    };
    if !truthy(doc.get("access_token")) {
        fail("login response has no access_token");
    }
    println!(
        "check: login status=200 token=received(not printed) user_id_stored={}",
        if truthy(doc.get("user_id")) {
            "true"
        } else {
            "false"
        }
    );
    let _: &Path = &state;
    exit(0);
}

//! Throwaway-account registration (`cargo xtask homeserver register`).

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const USAGE: &str = "usage: cargo xtask homeserver register [-h] --state-dir STATE_DIR [--url URL]\n                                   [--timeout TIMEOUT]";

const HELP: &str = "usage: cargo xtask homeserver register [-h] --state-dir STATE_DIR [--url URL]\n                                   [--timeout TIMEOUT]\n\nRegister the ephemeral throwaway account on the local test homeserver.\n\nReads username/password from credentials.json (mode 0600, under build/tmp),\nposts to the homeserver's loopback HTTP listener (never over the network),\nand stores the returned user_id and access token back into credentials.json\n(0600). No secret is printed, logged, or placed on a command line.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --state-dir STATE_DIR\n  --url URL             home server HTTP base URL (default: loopback from\n                        credentials.json)\n  --timeout TIMEOUT\n";

fn arg_error(msg: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("cargo xtask homeserver register: error: {msg}");
    exit(2)
}

fn fail(msg: &str) -> ! {
    eprintln!("register: error: {msg}");
    exit(1)
}

fn py_repr(v: &str) -> String {
    let quote = if v.contains('\'') && !v.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut s = String::new();
    s.push(quote);
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            c if c == quote => {
                s.push('\\');
                s.push(c);
            }
            c => s.push(c),
        }
    }
    s.push(quote);
    s
}

extern "C" {
    #[link_name = "umask"]
    fn libc_umask(mask: u32) -> u32;
}

/// Minimal HTTP/1.1 POST with Connection: close, like urllib for loopback.
/// Returns (status, body) or an error string in Python's URLError style.
fn post_json(url: &str, payload: &Value, timeout: f64) -> Result<(u16, Value), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL {url}"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse::<u16>().unwrap_or(80))
        }
        _ => (hostport.to_string(), 80),
    };
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "no address".to_string())?;
    let t = Duration::from_secs_f64(timeout.max(0.001));
    let mut stream = TcpStream::connect_timeout(&addr, t).map_err(|e| errno_text(&e))?;
    let _ = stream.set_read_timeout(Some(t));
    let _ = stream.set_write_timeout(Some(t));
    let data = serde_json::to_vec(payload).unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nHost: {hostport}\r\nUser-Agent: indigo-test-homeserver/1\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json\r\n\r\n",
        data.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| errno_text(&e))?;
    stream.write_all(&data).map_err(|e| errno_text(&e))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| errno_text(&e))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "bad response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut body = raw[split + 4..].to_vec();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = dechunk(&body);
    }
    let text = String::from_utf8_lossy(&body).into_owned();
    let text = if text.is_empty() {
        "{}".to_string()
    } else {
        text
    };
    let parsed = if status == 200 {
        serde_json::from_str(&text).unwrap_or(Value::Null)
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| json!({}))
    };
    Ok((status, parsed))
}

fn errno_text(e: &std::io::Error) -> String {
    let n = e.raw_os_error().unwrap_or(0);
    let t = e.to_string();
    format!("[Errno {n}] {}", t.split(" (os error").next().unwrap_or(""))
}

fn dechunk(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let Some(j) = b[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&b[i..i + j]);
        let n = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        let start = i + j + 2;
        out.extend_from_slice(&b[start..(start + n).min(b.len())]);
        i = start + n + 2;
    }
    out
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

fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

pub fn register(args: &[String]) {
    let mut state_dir: Option<String> = None;
    let mut url: Option<String> = None;
    let mut timeout = 30.0f64;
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
        if matches!(opt.as_str(), "--state-dir" | "--url" | "--timeout") {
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
            match opt.as_str() {
                "--state-dir" => state_dir = Some(v),
                "--url" => url = Some(v),
                _ => {
                    timeout = v.trim().parse::<f64>().unwrap_or_else(|_| {
                        arg_error(&format!(
                            "argument --timeout: invalid float value: {}",
                            py_repr(&v)
                        ))
                    })
                }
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

    unsafe {
        libc_umask(0o077);
    }
    let state = PathBuf::from(state_dir.unwrap());
    let creds_path = state.join("credentials.json");
    let text = match std::fs::read(&creds_path) {
        Ok(b) => match String::from_utf8(b) {
            Ok(s) => s,
            Err(_) => fail(&format!(
                "cannot read {}: 'utf-8' codec can't decode",
                creds_path.display()
            )),
        },
        Err(e) => fail(&format!(
            "cannot read {}: {}: '{}'",
            creds_path.display(),
            errno_text(&e),
            creds_path.display()
        )),
    };
    let mut creds: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => fail(&format!("cannot read {}: {e}", creds_path.display())),
    };

    let base = match url {
        Some(u) => u,
        None => {
            let host = creds
                .get("http_host")
                .map(py_str)
                .unwrap_or_else(|| "127.0.0.1".into());
            let port = creds
                .get("http_port")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "None".into());
            format!("http://{host}:{port}")
        }
    };
    let username = creds
        .get("username")
        .cloned()
        .unwrap_or_else(|| fail("'username'"));
    let password = creds
        .get("password")
        .cloned()
        .unwrap_or_else(|| fail("'password'"));
    let device_id = creds
        .get("device_id")
        .cloned()
        .unwrap_or_else(|| json!("INDIGO_TEST"));
    let endpoint = format!(
        "{}/_matrix/client/v3/register?kind=user",
        base.trim_end_matches('/')
    );

    let mut body = json!({
        "username": username,
        "password": password,
        "device_id": device_id,
        "initial_device_display_name": "Indigo QEMU test",
        "inhibit_login": false,
        "auth": {"type": "m.login.dummy"},
    });
    let (mut status, mut answer) = match post_json(&endpoint, &body, timeout) {
        Ok(r) => r,
        Err(e) => fail(&format!("<urlopen error {e}>")),
    };
    let mut attempts = 0;
    while status == 401 && truthy(answer.get("session")) && attempts < 2 {
        attempts += 1;
        let session = answer.get("session").cloned().unwrap_or(Value::Null);
        body["auth"] = json!({"type": "m.login.dummy", "session": session});
        match post_json(&endpoint, &body, timeout) {
            Ok(r) => {
                status = r.0;
                answer = r.1;
            }
            Err(e) => fail(&format!("<urlopen error {e}>")),
        }
    }

    if status != 200 {
        let errcode = answer
            .get("errcode")
            .map(py_str)
            .unwrap_or_else(|| "unknown".into());
        eprintln!("register: failed status={status} errcode={errcode}");
        exit(1);
    }
    if !truthy(answer.get("user_id")) || !truthy(answer.get("access_token")) {
        eprintln!("register: failed status=200 missing=user_id_or_access_token");
        exit(1);
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fallback_device = creds.get("device_id").cloned().unwrap_or_else(|| json!(""));
    let registered_device = answer.get("device_id").cloned().unwrap_or(fallback_device);
    if let Some(obj) = creds.as_object_mut() {
        obj.insert(
            "user_id".into(),
            answer.get("user_id").cloned().unwrap_or(Value::Null),
        );
        obj.insert(
            "access_token".into(),
            answer.get("access_token").cloned().unwrap_or(Value::Null),
        );
        obj.insert("registered_device_id".into(), registered_device);
        obj.insert("registered_at_unix".into(), json!(now));
    }
    // json.dumps(creds, indent=2, sort_keys=True): serde_json maps are sorted.
    let mut out = serde_json::to_string_pretty(&creds).unwrap_or_default();
    out.push('\n');
    let tmp = creds_path.with_file_name(".credentials.json.tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .unwrap_or_else(|e| fail(&errno_text(&e)));
    f.write_all(out.as_bytes())
        .unwrap_or_else(|e| fail(&errno_text(&e)));
    drop(f);
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    std::fs::rename(&tmp, &creds_path).unwrap_or_else(|e| fail(&errno_text(&e)));
    println!(
        "register: ok status=200 user_id_stored=true access_token_stored=true (values not printed)"
    );
    let _: &Path = &state;
    exit(0);
}

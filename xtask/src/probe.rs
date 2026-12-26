//! Stage 2 sync-support probe of the local test homeserver
//! (`cargo xtask homeserver probe`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Instant;

use serde_json::Value;

use crate::tlshttp;

const USAGE: &str = "usage: cargo xtask homeserver probe [-h] --state-dir STATE_DIR [--timeout TIMEOUT]\n                                [--longpoll-ms LONGPOLL_MS]";

const HELP: &str = "usage: cargo xtask homeserver probe [-h] --state-dir STATE_DIR [--timeout TIMEOUT]\n                                [--longpoll-ms LONGPOLL_MS]\n\nProbe a running local test homeserver over TLS for Stage 2 sync support.\n\nChecks, using the throwaway account in build/tmp/.../credentials.json:\n\n  1. GET  /_matrix/client/versions  (unstable_features for simplified Sliding\n     Sync: org.matrix.simplified_msc3575 / org.matrix.simplified_msc3575.stable)\n  2. POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync\n     - initial request (timeout=0): status, top-level keys, rooms/extensions\n     - incremental long-poll: `pos` is passed as a *query parameter* (MSC4186\n       simplified Sliding Sync; a body `pos` is ignored by Synapse and returns\n       immediately), measures elapsed time\n  3. Classic fallback GET /_matrix/client/v3/sync with a minimal inline JSON\n     filter, plus an incremental long-poll with since/timeout; also records\n     that POST /v3/sync is not accepted.\n  4. Second device login (fresh device_id) and /account/whoami.\n\nPrints only statuses, booleans, key names, byte counts and timings; never\nprints passwords, access tokens, response bodies or request headers.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --state-dir STATE_DIR\n  --timeout TIMEOUT\n  --longpoll-ms LONGPOLL_MS\n";

const SIMPLIFIED_PATH: &str = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";
const CLASSIC_PATH: &str = "/_matrix/client/v3/sync";
const UA: &str = "indigo-test-homeserver-probe/1";

fn arg_error(msg: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("cargo xtask homeserver probe: error: {msg}");
    exit(2)
}

fn fail(msg: &str) -> ! {
    eprintln!("probe: failed: {msg}");
    exit(1)
}

/// An exception the Python script does not catch: CPython prints the traceback
/// and exits 1. The message line is kept; the traceback frames cannot be.
fn uncaught(kind: &str, msg: &str) -> ! {
    eprintln!("{kind}: {msg}");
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

/// Python bool printed with %s.
fn py_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

/// str(value) as Python prints it with %s.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Array(_) | Value::Object(_) => py_repr(v),
        other => other.to_string(),
    }
}

/// repr(value) for containers, close to Python's.
fn py_repr(v: &Value) -> String {
    match v {
        Value::String(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Array(a) => format!("[{}]", a.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, x)| format!("'{k}': {}", py_repr(x)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => other.to_string(),
    }
}

fn key<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k)
        .unwrap_or_else(|| uncaught("KeyError", &format!("'{k}'")))
}

/// urllib.parse.quote_plus: keeps letters, digits, '_', '.', '-', '~' and
/// turns space into '+'.
fn quote_plus(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn urlencode(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v)))
        .collect::<Vec<_>>()
        .join("&")
}

struct Client {
    cfg: std::sync::Arc<rustls::ClientConfig>,
    port: u16,
    server_name: String,
    timeout: f64,
}

impl Client {
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        token: Option<&str>,
        timeout: Option<f64>,
    ) -> tlshttp::Response {
        // json.dumps(body): default separators ", " and ": ".
        let payload = body.map(|b| py_dumps(b).into_bytes());
        let extra: Vec<(&str, String)> = match token {
            Some(t) if !t.is_empty() => vec![("Authorization", format!("Bearer {t}"))],
            _ => vec![],
        };
        match tlshttp::request(
            &self.cfg,
            "127.0.0.1",
            self.port,
            &self.server_name,
            method,
            path,
            payload.as_deref(),
            &extra,
            UA,
            timeout.unwrap_or(self.timeout),
        ) {
            Ok(r) => r,
            Err(e) => uncaught("OSError", &e),
        }
    }
}

fn q(value: &str) -> String {
    let mut s = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            '\u{8}' => s.push_str("\\b"),
            '\u{c}' => s.push_str("\\f"),
            c if (c as u32) < 0x20 => s.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) > 0x7e => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    s.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// json.dumps(v) with the default separators.
fn py_dumps(v: &Value) -> String {
    match v {
        Value::String(s) => q(s),
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(py_dumps).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, x)| format!("{}: {}", q(k), py_dumps(x)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
    }
}

fn decode(data: &[u8]) -> Result<Value, ()> {
    let s = std::str::from_utf8(data).map_err(|_| ())?;
    serde_json::from_str(s).map_err(|_| ())
}

fn parse_or_die(data: &[u8]) -> Value {
    match std::str::from_utf8(data) {
        Ok(s) => serde_json::from_str(s)
            .unwrap_or_else(|e| uncaught("json.decoder.JSONDecodeError", &e.to_string())),
        Err(e) => uncaught("UnicodeDecodeError", &e.to_string()),
    }
}

fn sorted_keys(v: &Value) -> String {
    match v {
        Value::Object(o) => {
            let mut ks: Vec<&String> = o.keys().collect();
            ks.sort();
            ks.into_iter().cloned().collect::<Vec<_>>().join(",")
        }
        _ => uncaught("AttributeError", "'list' object has no attribute 'keys'"),
    }
}

fn elapsed_ms(t0: Instant) -> u64 {
    (t0.elapsed().as_secs_f64() * 1000.0) as u64
}

pub fn probe(args: &[String]) {
    let mut state_dir: Option<String> = None;
    let mut timeout = 15.0f64;
    let mut longpoll_ms: i64 = 750;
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
        if matches!(opt.as_str(), "--state-dir" | "--timeout" | "--longpoll-ms") {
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
                "--timeout" => {
                    timeout = v.trim().parse::<f64>().unwrap_or_else(|_| {
                        arg_error(&format!("argument --timeout: invalid float value: '{v}'"))
                    })
                }
                _ => {
                    let t = v.trim();
                    let t2 = t.strip_prefix('+').unwrap_or(t);
                    longpoll_ms = t2.parse::<i64>().unwrap_or_else(|_| {
                        arg_error(&format!("argument --longpoll-ms: invalid int value: '{v}'"))
                    });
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

    let state = PathBuf::from(state_dir.unwrap());
    let creds_path = state.join("credentials.json");
    let creds: Value = match fs::read(&creds_path) {
        Ok(b) => match std::str::from_utf8(&b) {
            Ok(s) => match serde_json::from_str(s) {
                Ok(v) => v,
                Err(e) => fail(&format!("cannot read credentials.json: {e}")),
            },
            Err(e) => fail(&format!("cannot read credentials.json: {e}")),
        },
        Err(e) => fail(&format!(
            "cannot read credentials.json: {}: '{}'",
            tlshttp::errno_text(&e),
            creds_path.display()
        )),
    };
    let ca_cert = match creds.get("ca_cert") {
        Some(v) if truthy(Some(v)) => py_str(v),
        _ => state.join("ca.pem").to_string_lossy().into_owned(),
    };
    let port = {
        let v = key(&creds, "tls_port");
        match v {
            Value::Number(n) => n.as_f64().unwrap_or(0.0) as i64,
            Value::String(s) => s
                .trim()
                .parse::<i64>()
                .unwrap_or_else(|_| uncaught("ValueError", "invalid literal for int()")),
            _ => uncaught("TypeError", "int() argument error"),
        }
    } as u16;
    let server_name = py_str(key(&creds, "server_name"));
    let cfg = match tlshttp::client_config(&ca_cert) {
        Ok(c) => c,
        Err(e) => uncaught("ssl.SSLError", &e),
    };
    let client = Client {
        cfg,
        port,
        server_name: server_name.clone(),
        timeout,
    };

    // 1. versions / unstable_features
    let r = client.request("GET", "/_matrix/client/versions", None, None, None);
    if r.status != 200 {
        fail(&format!("versions status={}", r.status));
    }
    let versions_doc = parse_or_die(&r.body);
    let empty = Value::Object(Default::default());
    let unstable = versions_doc
        .get("unstable_features")
        .unwrap_or(&empty)
        .clone();
    println!(
        "probe: versions status=200 tls={} cert=valid server_name={server_name}",
        r.tls_version
    );
    println!(
        "probe: unstable_features org.matrix.simplified_msc3575={} org.matrix.simplified_msc3575.stable={}",
        py_bool(truthy(unstable.get("org.matrix.simplified_msc3575"))),
        py_bool(truthy(unstable.get("org.matrix.simplified_msc3575.stable")))
    );

    let login = |device_id: &str, display_name: &str| -> (u16, Value) {
        let body = serde_json::json!({
            "type": "m.login.password",
            "identifier": {"type": "m.id.user", "user": key(&creds, "username").clone()},
            "password": key(&creds, "password").clone(),
            "device_id": device_id,
            "initial_device_display_name": display_name,
        });
        let r = client.request("POST", "/_matrix/client/v3/login", Some(&body), None, None);
        let doc = decode(&r.body).unwrap_or_else(|_| Value::Object(Default::default()));
        (r.status, doc)
    };

    // Login a fresh device (also proves a second device/login works).
    let (status, login_doc) = login("INDIGO_PROBE", "Indigo probe");
    if status != 200 || !truthy(login_doc.get("access_token")) {
        let errcode = login_doc
            .get("errcode")
            .map(py_str)
            .unwrap_or_else(|| "unknown".into());
        fail(&format!("probe login status={status} errcode={errcode}"));
    }
    let token = py_str(key(&login_doc, "access_token"));
    let dev = login_doc
        .get("device_id")
        .map(py_str)
        .unwrap_or_else(|| "INDIGO_PROBE".into());
    println!("probe: login status=200 device_id={dev} token=received(not printed)");

    let r = client.request(
        "GET",
        "/_matrix/client/v3/account/whoami",
        None,
        Some(&token),
        None,
    );
    let who = if r.status == 200 {
        parse_or_die(&r.body)
    } else {
        Value::Object(Default::default())
    };
    println!(
        "probe: whoami status={} device_match={}",
        r.status,
        py_bool(who.get("device_id").and_then(|d| d.as_str()) == Some("INDIGO_PROBE"))
    );

    // 2a. Simplified Sliding Sync initial request.
    let ss_body = serde_json::json!({
        "lists": {
            "all": {
                "ranges": [[0, 7]],
                "timeline_limit": 8,
                "required_state": [["m.room.name", ""], ["m.room.encryption", ""]],
            }
        },
        "room_subscriptions": {},
        "extensions": {
            "to_device": {"enabled": true, "limit": 16},
            "e2ee": {"enabled": true},
        },
    });
    let r = client.request(
        "POST",
        &format!("{SIMPLIFIED_PATH}?timeout=0"),
        Some(&ss_body),
        Some(&token),
        None,
    );
    println!(
        "probe: simplified_sync initial status={} content_type={} bytes={}",
        r.status,
        r.content_type.split(';').next().unwrap_or(""),
        r.body.len()
    );
    if r.status == 200 {
        let ss_doc = parse_or_die(&r.body);
        let ext_empty = Value::Object(Default::default());
        let extensions = ss_doc.get("extensions").unwrap_or(&ext_empty);
        let e2ee_empty = Value::Object(Default::default());
        let e2ee = extensions.get("e2ee").unwrap_or(&e2ee_empty);
        let td_empty = Value::Object(Default::default());
        let to_device = extensions.get("to_device").unwrap_or(&td_empty);
        let rooms = match ss_doc.get("rooms") {
            None => 0,
            Some(Value::Object(o)) => o.len(),
            Some(_) => uncaught("TypeError", "object of type has no len()"),
        };
        println!(
            "probe: simplified_sync keys={} rooms={} to_device_events={} e2ee_otk={}",
            sorted_keys(&ss_doc),
            rooms,
            py_bool(to_device.get("events").is_some()),
            py_bool(e2ee.get("device_one_time_keys_count").is_some())
        );
        let pos = ss_doc.get("pos").cloned().unwrap_or(Value::Null);
        if truthy(Some(&pos)) {
            let query = urlencode(&[("timeout", longpoll_ms.to_string()), ("pos", py_str(&pos))]);
            let t0 = Instant::now();
            let r2 = client.request(
                "POST",
                &format!("{SIMPLIFIED_PATH}?{query}"),
                Some(&ss_body),
                Some(&token),
                Some(timeout),
            );
            let elapsed = elapsed_ms(t0);
            let doc2 = if r2.status == 200 {
                parse_or_die(&r2.body)
            } else {
                Value::Object(Default::default())
            };
            println!(
                "probe: simplified_sync longpoll status={} elapsed_ms={} same_pos={} keys={}",
                r2.status,
                elapsed,
                py_bool(doc2.get("pos").cloned().unwrap_or(Value::Null) == pos),
                sorted_keys(&doc2)
            );
            // Probe body pos is ignored by Synapse (simplified MSC4186 uses query pos).
            let mut body3 = ss_body.clone();
            body3
                .as_object_mut()
                .unwrap()
                .insert("pos".into(), pos.clone());
            let t0 = Instant::now();
            let r3 = client.request(
                "POST",
                &format!("{SIMPLIFIED_PATH}?timeout={longpoll_ms}"),
                Some(&body3),
                Some(&token),
                None,
            );
            let elapsed3 = elapsed_ms(t0);
            println!(
                "probe: simplified_sync body_pos status={} elapsed_ms={} (ignored_if_small)",
                r3.status, elapsed3
            );
        }
    } else {
        match decode(&r.body) {
            Ok(err) => {
                let errcode = err
                    .get("errcode")
                    .map(py_str)
                    .unwrap_or_else(|| "unknown".into());
                let error: String =
                    py_str(err.get("error").unwrap_or(&Value::String(String::new())))
                        .chars()
                        .take(120)
                        .collect();
                println!("probe: simplified_sync errcode={errcode} error={error}");
            }
            Err(_) => println!("probe: simplified_sync errcode=non_json"),
        }
    }

    // 3. Classic /sync fallback.
    let classic_filter = serde_json::json!({
        "presence": {"not_types": ["*"]},
        "account_data": {"types": []},
        "room": {
            "timeline": {"limit": 8},
            "state": {"types": ["m.room.name", "m.room.encryption", "m.room.member"]},
            "ephemeral": {"types": []},
            "account_data": {"types": []},
        },
        "to_device": {"limit": 16},
    });
    // json.dumps(classic_filter, separators=(",", ":"))
    let filter_compact = serde_json::to_string(&classic_filter).unwrap_or_default();
    let query = urlencode(&[("timeout", "0".into()), ("filter", filter_compact.clone())]);
    let r = client.request(
        "GET",
        &format!("{CLASSIC_PATH}?{query}"),
        None,
        Some(&token),
        None,
    );
    println!(
        "probe: classic_sync initial status={} content_type={} bytes={}",
        r.status,
        r.content_type.split(';').next().unwrap_or(""),
        r.body.len()
    );
    if r.status == 200 {
        let classic = parse_or_die(&r.body);
        let all = [
            "next_batch",
            "to_device",
            "device_lists",
            "device_one_time_keys_count",
            "device_unused_fallback_key_types",
            "rooms",
            "account_data",
            "presence",
        ];
        let five = [
            "next_batch",
            "to_device",
            "device_lists",
            "device_one_time_keys_count",
            "device_unused_fallback_key_types",
        ];
        let present: Vec<&str> = all
            .iter()
            .copied()
            .filter(|k| classic.get(*k).is_some())
            .collect();
        let absent: Vec<&str> = five
            .iter()
            .copied()
            .filter(|k| classic.get(*k).is_none())
            .collect();
        let rooms_empty = Value::Object(Default::default());
        let join_owner = classic.get("rooms").unwrap_or(&rooms_empty).clone();
        let join_empty = Value::Object(Default::default());
        let join = join_owner.get("join").unwrap_or(&join_empty);
        let mut timeline_events = 0usize;
        let mut join_rooms = 0usize;
        if let Value::Object(j) = join {
            join_rooms = j.len();
            for room in j.values() {
                if let Some(Value::Array(ev)) = room.get("timeline").and_then(|t| t.get("events")) {
                    timeline_events += ev.len();
                }
            }
        }
        println!(
            "probe: classic_sync keys_present={} keys_absent={} join_rooms={} timeline_events={}",
            present.join(","),
            if absent.is_empty() {
                "none".to_string()
            } else {
                absent.join(",")
            },
            join_rooms,
            timeline_events
        );
        let since = classic.get("next_batch").cloned().unwrap_or(Value::Null);
        if truthy(Some(&since)) {
            let query2 = urlencode(&[
                ("since", py_str(&since)),
                ("timeout", longpoll_ms.to_string()),
                ("filter", filter_compact.clone()),
            ]);
            let t0 = Instant::now();
            let r2 = client.request(
                "GET",
                &format!("{CLASSIC_PATH}?{query2}"),
                None,
                Some(&token),
                None,
            );
            let elapsed = elapsed_ms(t0);
            let doc2 = if r2.status == 200 {
                parse_or_die(&r2.body)
            } else {
                Value::Object(Default::default())
            };
            println!(
                "probe: classic_sync longpoll status={} elapsed_ms={} keys={}",
                r2.status,
                elapsed,
                sorted_keys(&doc2)
            );
        }
    } else {
        let errcode = parse_or_die(&r.body)
            .get("errcode")
            .map(py_str)
            .unwrap_or_else(|| "unknown".into());
        println!("probe: classic_sync errcode={errcode}");
    }

    let empty_body = serde_json::json!({});
    let r = client.request(
        "POST",
        &format!("{CLASSIC_PATH}?timeout=0"),
        Some(&empty_body),
        Some(&token),
        None,
    );
    let errcode = if r.body.is_empty() {
        "none".to_string()
    } else {
        parse_or_die(&r.body)
            .get("errcode")
            .map(py_str)
            .unwrap_or_else(|| "none".into())
    };
    println!(
        "probe: classic_sync POST status={} errcode={errcode}",
        r.status
    );

    // 4. Second device login (same throwaway account, distinct device_id).
    let (status, second) = login("INDIGO_SECOND", "Indigo second device");
    let token2 = second.get("access_token").cloned().unwrap_or(Value::Null);
    let dev2 = second
        .get("device_id")
        .map(py_str)
        .unwrap_or_else(|| "INDIGO_SECOND".into());
    println!(
        "probe: second_device_login status={status} device_id={dev2} token_received={}",
        py_bool(truthy(Some(&token2)))
    );
    if truthy(Some(&token2)) {
        let t2 = py_str(&token2);
        let r = client.request(
            "GET",
            "/_matrix/client/v3/account/whoami",
            None,
            Some(&t2),
            None,
        );
        let who2 = if r.status == 200 {
            parse_or_die(&r.body)
        } else {
            Value::Object(Default::default())
        };
        // Python: who2.get("user_id") == who.get("user_id"); both missing means equal.
        println!(
            "probe: second_device_whoami status={} device_match={} same_user={}",
            r.status,
            py_bool(who2.get("device_id").and_then(|d| d.as_str()) == Some("INDIGO_SECOND")),
            py_bool(who2.get("user_id") == who.get("user_id"))
        );
    }
    let _: &Path = &state;
    exit(0);
}

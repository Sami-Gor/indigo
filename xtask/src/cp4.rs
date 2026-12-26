//! Stage 2 CP4 host live check (`cargo xtask homeserver cp4-verify`).

use std::path::PathBuf;
use std::process::exit;

use serde_json::Value;

use crate::cp3::{
    ca_of, exc_name, key, load_state, or_empty_str, parse_or_die, parse_state_timeout, py_str,
    request, tls_port_of,
};
use crate::tlshttp;

const USAGE: &str = "usage: cargo xtask homeserver cp4-verify [-h] --state-dir STATE_DIR\n                                     [--timeout TIMEOUT]";

const HELP: &str = "usage: cargo xtask homeserver cp4-verify [-h] --state-dir STATE_DIR\n                                     [--timeout TIMEOUT]\n\nStage 2 CP4 host live check against the local throwaway test homeserver.\n\nOver TLS (SNI + hostname verification against the generated ca.pem) via the\nsame proxy name the guest uses (127.0.0.1:<tls-port>), with the throwaway\naccount from <state>/test-config.json:\n\n  1. POST /_matrix/client/v3/login                 (password login -> token)\n  2. GET  /_matrix/client/v3/sync?timeout=0&filter=...  (initial minimal sync)\n  3. GET  /_matrix/client/v3/sync?since=<next_batch>&timeout=0 (incremental)\n  4. POST /_matrix/client/v3/keys/query             (device + cross-signing keys)\n\nPrints only statuses and booleans; never prints the password, access token,\nresponse bodies, or message bodies.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --state-dir STATE_DIR\n  --timeout TIMEOUT\n";

const UA: &str = "indigo-test-homeserver-cp4/1";

fn fail(msg: &str) -> ! {
    eprintln!("cp4-verify: failed: {msg}");
    exit(1)
}

fn tf(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// urllib.parse.quote(s, safe=""): keeps letters, digits, '_', '.', '-', '~'.
fn quote(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn b(v: bool) -> &'static str {
    tf(v)
}

pub fn cp4_verify(args: &[String]) {
    let (state_dir, timeout) =
        parse_state_timeout(args, "cargo xtask homeserver cp4-verify", USAGE, HELP, 15.0);
    let state = PathBuf::from(state_dir);
    let (cfgj, creds) = load_state(&state, "cp4-verify");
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

    // 1. Password login.
    let login = serde_json::json!({
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": key(&cfgj, "username").clone()},
        "password": key(&cfgj, "password").clone(),
        "initial_device_display_name": "indigo-cp4-verify",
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
        fail(&format!("login status={}", r.status));
    }
    let doc = parse_or_die_uncaught(&r.body);
    let token = or_empty_str(doc.get("access_token"));
    let user_id = or_empty_str(doc.get("user_id"));
    if token.is_empty() || user_id.is_empty() {
        fail("login response missing token/user");
    }
    println!(
        "cp4-verify: login status=200 tls={} token_redacted=true",
        r.tls_version
    );

    // 2. Initial minimal /sync.
    let minimal_filter = serde_json::json!({
        "to_device": {"limit": 10},
        "device_lists": true,
        "device_one_time_keys_count": true,
        "presence": {"not_types": ["*"]},
        "account_data": {"types": []},
        "room": {
            "timeline": {"limit": 1},
            "state": {"types": ["m.room.name", "m.room.encryption"]},
            "ephemeral": {"types": []},
            "account_data": {"types": []},
        },
    });
    let filter_q = quote(&serde_json::to_string(&minimal_filter).unwrap_or_default());
    let r = match request(
        &cfg,
        tls_port,
        &server_name,
        "GET",
        &format!("/_matrix/client/v3/sync?timeout=0&filter={filter_q}"),
        None,
        Some(&token),
        UA,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => fail(&format!("TLS /sync failed: {}", exc_name(&e))),
    };
    if r.status != 200 {
        fail(&format!("initial sync status={}", r.status));
    }
    let sync_doc = parse_or_die_uncaught(&r.body);
    let next_batch = or_empty_str(sync_doc.get("next_batch"));
    if next_batch.is_empty() {
        fail("initial sync has no next_batch");
    }
    let to_device_present = sync_doc.get("to_device").is_some();
    let device_lists_present = sync_doc.get("device_lists").is_some();
    println!(
        "cp4-verify: sync_initial status=200 tls={} parity=GET min_filter=true next_batch_present=true to_device_present={} device_lists_present={}",
        r.tls_version,
        b(to_device_present),
        b(device_lists_present)
    );

    // 3. Incremental /sync with since=<next_batch>.
    let r = match request(
        &cfg,
        tls_port,
        &server_name,
        "GET",
        &format!(
            "/_matrix/client/v3/sync?timeout=0&since={}",
            quote(&next_batch)
        ),
        None,
        Some(&token),
        UA,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => fail(&format!("TLS incremental /sync failed: {}", exc_name(&e))),
    };
    if r.status != 200 {
        fail(&format!("incremental sync status={}", r.status));
    }
    let inc_doc = parse_or_die_uncaught(&r.body);
    let inc_next = or_empty_str(inc_doc.get("next_batch"));
    if inc_next.is_empty() {
        fail("incremental sync has no next_batch");
    }
    println!(
        "cp4-verify: sync_incremental status=200 tls={} since_used=true next_batch_present=true",
        r.tls_version
    );

    // 4. keys/query for our own user (device keys + cross-signing).
    let body = serde_json::json!({"device_keys": {user_id.clone(): []}, "timeout": 5000});
    let r = match request(
        &cfg,
        tls_port,
        &server_name,
        "POST",
        "/_matrix/client/v3/keys/query",
        Some(&body),
        Some(&token),
        UA,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => fail(&format!("TLS keys/query failed: {}", exc_name(&e))),
    };
    if r.status != 200 {
        fail(&format!("keys/query status={}", r.status));
    }
    let kq = parse_or_die_uncaught(&r.body);
    let empty = Value::Object(Default::default());
    let device_keys = match kq.get("device_keys") {
        Some(v) if crate::cp3::truthy(Some(v)) => v.clone(),
        _ => empty.clone(),
    };
    let user_devices = match device_keys.get(&user_id) {
        Some(v) if crate::cp3::truthy(Some(v)) => v.clone(),
        _ => empty.clone(),
    };
    let device_keys_present = matches!(user_devices, Value::Object(ref o) if !o.is_empty());
    let devices = match &user_devices {
        Value::Object(o) => o.len(),
        Value::Array(a) => a.len(),
        _ => 0,
    };
    // Cross-signing key sections may be present (and possibly empty for a
    // throwaway account without cross-signing set up).
    let cross_signing_sections = ["master_keys", "self_signing_keys", "user_signing_keys"]
        .iter()
        .filter(|k| kq.get(**k).is_some())
        .count();
    println!(
        "cp4-verify: keys_query status=200 tls={} device_keys_present={} devices={} cross_signing_sections={}",
        r.tls_version,
        b(device_keys_present),
        devices,
        cross_signing_sections
    );
    // A throwaway account that has only logged in has no uploaded device keys
    // yet; the response shape (device_keys + cross-signing sections) is what
    // this live check verifies. Device-key trust is computed in core tests.
    println!(
        "cp4-verify: keys_query_shape device_keys_section={} cross_signing_section={}",
        b(matches!(kq.get("device_keys"), Some(Value::Object(_)))),
        b(cross_signing_sections > 0)
    );
    exit(0);
}

/// json.loads(data.decode()) where the script does not catch errors.
fn parse_or_die_uncaught(data: &[u8]) -> Value {
    let _ = parse_or_die;
    match std::str::from_utf8(data) {
        Ok(s) => serde_json::from_str(s).unwrap_or_else(|e| {
            eprintln!("json.decoder.JSONDecodeError: {e}");
            exit(1)
        }),
        Err(e) => {
            eprintln!("UnicodeDecodeError: {e}");
            exit(1)
        }
    }
}

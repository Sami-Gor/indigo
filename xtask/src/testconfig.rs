//! Throwaway room/canary seeding and Stage 2 test-config.json writer
//! (`cargo xtask homeserver test-config`).

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::exit;

use serde_json::Value;

use crate::tlshttp;

const USAGE: &str = "usage: cargo xtask homeserver test-config [-h] --state-dir STATE_DIR\n                                      [--canary CANARY]\n                                      [--room-name ROOM_NAME] [--force-room]\n                                      [--timeout TIMEOUT]";

const HELP: &str = "usage: cargo xtask homeserver test-config [-h] --state-dir STATE_DIR\n                                      [--canary CANARY]\n                                      [--room-name ROOM_NAME] [--force-room]\n                                      [--timeout TIMEOUT]\n\nSeed a throwaway room/canary and write the Stage 2 test-config.json.\n\nUses the running local test homeserver (cargo xtask homeserver start) and\nthe throwaway account in credentials.json. Creates a private room, sends a\ncanary m.room.message, and confirms via simplified Sliding Sync that the\ncanary event is visible in the room timeline.\n\nWrites, all under build/tmp (ignored by git, 0700 dirs / 0600 files):\n  - <state>/test-config.json                     (host-side reference)\n  - <state>/initfs-extra/etc/indigo/test-config.json\n    (point VIOLET_INITFS_EXTRA at <state>/initfs-extra to inject it into the\n     guest image at /etc/indigo/test-config.json)\n\ntest-config.json fields:\n  hostname           test homeserver name the guest dials (e.g. indigo-hs.test)\n  username           throwaway Matrix localpart (no @ or :server)\n  password           throwaway account password\n  unlock_passphrase  random passphrase for the Stage 2 encrypted session store\n  room_id            throwaway room id the account is joined to\n  canary_message     m.room.message body used as a sync/decrypt canary\n  ca_cert            guest path of the trust bundle (/etc/ssl/certs/ca-certificates.crt),\n                     populated by building the image with VIOLET_SSL_CERTS=<state>/ca.pem\n\nPrints only statuses/booleans/paths; never prints credentials, tokens or the\npassphrase.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --state-dir STATE_DIR\n  --canary CANARY\n  --room-name ROOM_NAME\n  --force-room          create a new room even if test-config.json has one\n  --timeout TIMEOUT\n";

const SIMPLIFIED_PATH: &str = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";
const GUEST_CA_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
const UA: &str = "indigo-test-homeserver-test-config/1";

fn arg_error(msg: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("cargo xtask homeserver test-config: error: {msg}");
    exit(2)
}

fn fail(msg: &str) -> ! {
    eprintln!("test-config: failed: {msg}");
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

fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

extern "C" {
    #[link_name = "umask"]
    fn libc_umask(mask: u32) -> u32;
}

fn urandom(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let mut f =
        fs::File::open("/dev/urandom").unwrap_or_else(|e| uncaught("OSError", &e.to_string()));
    std::io::Read::read_exact(&mut f, &mut buf)
        .unwrap_or_else(|e| uncaught("OSError", &e.to_string()));
    buf
}

fn token_hex(n: usize) -> String {
    urandom(n).iter().map(|b| format!("{b:02x}")).collect()
}

/// secrets.token_urlsafe(n): n random bytes, URL-safe base64 without padding.
fn token_urlsafe(n: usize) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let buf = urandom(n);
    let mut s = String::new();
    for chunk in buf.chunks(3) {
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            s.push(char::from(ALPHA[((v >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    s
}

/// json.dumps for a string, ensure_ascii=True.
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

fn chmod(p: &Path, mode: u32) {
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
}

/// write_private(): parent dirs created and chmod 0700, temp file, chmod, rename.
fn write_private(path: &Path, text: &str, mode: u32) {
    let parent = path.parent().unwrap_or(Path::new("."));
    if !parent.is_dir() {
        // Path.mkdir(parents=True, exist_ok=True): mode 0o700 masked by umask.
        fs::create_dir_all(parent).unwrap_or_else(|e| {
            uncaught(
                "OSError",
                &format!("{}: '{}'", tlshttp::errno_text(&e), parent.display()),
            )
        });
        chmod(parent, 0o700);
    }
    chmod(parent, 0o700);
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{name}.tmp"));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .unwrap_or_else(|e| {
            uncaught(
                "OSError",
                &format!("{}: '{}'", tlshttp::errno_text(&e), tmp.display()),
            )
        });
    f.write_all(text.as_bytes())
        .unwrap_or_else(|e| uncaught("OSError", &e.to_string()));
    drop(f);
    chmod(&tmp, mode);
    fs::rename(&tmp, path).unwrap_or_else(|e| uncaught("OSError", &e.to_string()));
}

struct Ctx {
    cfg: std::sync::Arc<rustls::ClientConfig>,
    port: u16,
    server_name: String,
    timeout: f64,
}

impl Ctx {
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        token: Option<&str>,
    ) -> (u16, Vec<u8>) {
        let payload = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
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
            self.timeout,
        ) {
            Ok(r) => (r.status, r.body),
            Err(e) => uncaught("OSError", &e),
        }
    }
}

fn parse_json(data: &[u8]) -> Value {
    match std::str::from_utf8(data) {
        Ok(s) => serde_json::from_str(s)
            .unwrap_or_else(|e| uncaught("json.decoder.JSONDecodeError", &e.to_string())),
        Err(e) => uncaught("UnicodeDecodeError", &e.to_string()),
    }
}

fn key<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k)
        .unwrap_or_else(|| uncaught("KeyError", &format!("'{k}'")))
}

pub fn test_config(args: &[String]) {
    let mut state_dir: Option<String> = None;
    let mut canary = "indigo test canary".to_string();
    let mut room_name = "Indigo Test Room".to_string();
    let mut force_room = false;
    let mut timeout = 15.0f64;
    let mut i = 0;
    let mut unrecognized: Vec<String> = Vec::new();
    while i < args.len() {
        let a = args[i].clone();
        if a == "-h" || a == "--help" {
            print!("{HELP}");
            exit(0);
        }
        if a == "--force-room" {
            force_room = true;
            i += 1;
            continue;
        }
        let (opt, inline) = match a.split_once('=') {
            Some((o, v)) if o.starts_with("--") => (o.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        if opt == "--force-room" && inline.is_some() {
            arg_error(&format!(
                "argument --force-room: ignored explicit argument '{}'",
                inline.clone().unwrap_or_default()
            ));
        }
        if matches!(
            opt.as_str(),
            "--state-dir" | "--canary" | "--room-name" | "--timeout"
        ) {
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
                "--canary" => canary = v,
                "--room-name" => room_name = v,
                _ => {
                    timeout = v.trim().parse::<f64>().unwrap_or_else(|_| {
                        arg_error(&format!("argument --timeout: invalid float value: '{v}'"))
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
    let state_arg = PathBuf::from(state_dir.unwrap());
    let state = fs::canonicalize(&state_arg)
        .unwrap_or_else(|_| std::path::absolute(&state_arg).unwrap_or(state_arg.clone()));
    let creds_path = state.join("credentials.json");
    let creds_text = match fs::read(&creds_path) {
        Ok(b) => b,
        Err(e) => uncaught(
            if e.kind() == std::io::ErrorKind::NotFound {
                "FileNotFoundError"
            } else {
                "OSError"
            },
            &format!("{}: '{}'", tlshttp::errno_text(&e), creds_path.display()),
        ),
    };
    let creds: Value = match std::str::from_utf8(&creds_text) {
        Ok(s) => serde_json::from_str(s)
            .unwrap_or_else(|e| uncaught("json.decoder.JSONDecodeError", &e.to_string())),
        Err(e) => uncaught("UnicodeDecodeError", &e.to_string()),
    };
    let server_name = match key(&creds, "server_name") {
        Value::String(s) => s.clone(),
        other => py_str(other),
    };
    let tls_port: u16 = {
        let v = key(&creds, "tls_port");
        let n = match v {
            Value::Number(n) => n.as_f64().map(|f| f as i64),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            Value::Bool(b) => Some(*b as i64),
            _ => None,
        };
        n.unwrap_or_else(|| uncaught("ValueError", "invalid literal for int()")) as u16
    };
    let ca_cert = match creds.get("ca_cert") {
        Some(v) if truthy(Some(v)) => py_str(v),
        _ => state.join("ca.pem").to_string_lossy().into_owned(),
    };
    let config_path = state.join("test-config.json");

    let cfg = match tlshttp::client_config(&ca_cert) {
        Ok(c) => c,
        Err(e) => uncaught("OSError", &e),
    };
    let ctx = Ctx {
        cfg,
        port: tls_port,
        server_name: server_name.clone(),
        timeout,
    };

    let login = serde_json::json!({
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": key(&creds, "username").clone()},
        "password": key(&creds, "password").clone(),
        "device_id": "INDIGO_HOSTSEED",
        "initial_device_display_name": "Indigo test config seeding",
    });
    let (status, data) = ctx.request("POST", "/_matrix/client/v3/login", Some(&login), None);
    if status != 200 {
        fail(&format!("login status={status}"));
    }
    let token = parse_json(&data)
        .get("access_token")
        .filter(|t| truthy(Some(t)))
        .map(py_str);
    let token = match token {
        Some(t) => t,
        None => fail("login response had no access_token"),
    };
    println!("test-config: login status=200 token=received(not printed)");

    let mut existing = Value::Object(Default::default());
    if config_path.is_file() && !force_room {
        if let Ok(b) = fs::read(&config_path) {
            if let Ok(s) = std::str::from_utf8(&b) {
                if let Ok(v) = serde_json::from_str::<Value>(s) {
                    existing = v;
                }
            }
        }
    }

    let simplified_sync = |room_id: Option<&str>| -> (u16, Vec<u8>) {
        let subs = match room_id {
            Some(r) => {
                serde_json::json!({ r: { "timeline_limit": 8, "required_state": [["m.room.name", ""], ["m.room.encryption", ""]] } })
            }
            None => serde_json::json!({}),
        };
        let body = serde_json::json!({
            "lists": {},
            "room_subscriptions": subs,
            "extensions": {"to_device": {"enabled": true, "limit": 16}, "e2ee": {"enabled": true}},
        });
        ctx.request(
            "POST",
            &format!("{SIMPLIFIED_PATH}?timeout=0"),
            Some(&body),
            Some(&token),
        )
    };

    let mut room_id: Option<String> = existing
        .get("room_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if let Some(r) = room_id.clone() {
        let (status, data) = simplified_sync(Some(&r));
        if status != 200 {
            room_id = None;
        } else {
            let doc = parse_json(&data);
            let in_rooms = doc
                .get("rooms")
                .map(|rooms| rooms.get(&r).is_some())
                .unwrap_or(false);
            if !in_rooms {
                room_id = None;
            }
        }
        println!(
            "test-config: reused_room={}",
            if room_id.is_some() { "true" } else { "false" }
        );
    }

    if room_id.is_none() {
        let body = serde_json::json!({"name": room_name, "preset": "private_chat"});
        let (status, data) = ctx.request(
            "POST",
            "/_matrix/client/v3/createRoom",
            Some(&body),
            Some(&token),
        );
        if status != 200 {
            fail(&format!("createRoom status={status}"));
        }
        room_id = parse_json(&data)
            .get("room_id")
            .filter(|v| truthy(Some(v)))
            .map(py_str);
        if room_id.is_none() {
            fail("createRoom response had no room_id");
        }
        println!("test-config: createRoom status=200 room_created=true");
    }
    let room_id = room_id.unwrap();

    let txn = format!("indigo-canary-{}", token_hex(6));
    let quoted_room = room_id.replace('!', "%21").replace(':', "%3A");
    let body = serde_json::json!({"msgtype": "m.text", "body": canary});
    let (status, data) = ctx.request(
        "PUT",
        &format!("/_matrix/client/v3/rooms/{quoted_room}/send/m.room.message/{txn}"),
        Some(&body),
        Some(&token),
    );
    if status != 200 {
        let errcode = parse_json(&data)
            .get("errcode")
            .map(py_str)
            .unwrap_or_else(|| "unknown".into());
        fail(&format!("send canary status={status} errcode={errcode}"));
    }
    println!("test-config: send_canary status=200 event_id_stored=true");

    let (status, data) = simplified_sync(Some(&room_id));
    let mut seen = false;
    if status == 200 {
        let doc = parse_json(&data);
        if let Some(Value::Array(tl)) = doc
            .get("rooms")
            .and_then(|r| r.get(&room_id))
            .and_then(|r| r.get("timeline"))
        {
            for event in tl {
                if event.get("type").and_then(|t| t.as_str()) == Some("m.room.message")
                    && event
                        .get("content")
                        .and_then(|c| c.get("body"))
                        .and_then(|b| b.as_str())
                        == Some(canary.as_str())
                {
                    seen = true;
                    break;
                }
            }
        }
    }
    println!(
        "test-config: simplified_sync_canary status={status} canary_visible={}",
        if seen { "true" } else { "false" }
    );
    if !seen {
        fail("canary not visible in simplified Sliding Sync room timeline");
    }

    let unlock = match existing.get("unlock_passphrase") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => token_urlsafe(24),
    };

    // json.dumps(test_config, indent=2, sort_keys=True) + "\n"
    let text = format!(
        "{{\n  \"ca_cert\": {},\n  \"canary_message\": {},\n  \"hostname\": {},\n  \"password\": {},\n  \"room_id\": {},\n  \"unlock_passphrase\": {},\n  \"username\": {}\n}}\n",
        q(GUEST_CA_PATH),
        q(&canary),
        q(&server_name),
        q(&py_str(key(&creds, "password"))),
        q(&room_id),
        q(&unlock),
        q(&py_str(key(&creds, "username"))),
    );
    write_private(&config_path, &text, 0o600);
    let profile_dir = state.join("initfs-extra");
    let injected = profile_dir
        .join("etc")
        .join("indigo")
        .join("test-config.json");
    write_private(&injected, &text, 0o600);
    println!(
        "test-config: wrote {} (mode 0600; values not printed)",
        config_path.display()
    );
    println!(
        "test-config: wrote {} for VIOLET_INITFS_EXTRA={}",
        injected.display(),
        profile_dir.display()
    );
    println!("test-config: fields=ca_cert,canary_message,hostname,password,room_id,unlock_passphrase,username");
    println!("test-config: ca_for_VIOLET_SSL_CERTS={ca_cert}");
    println!(
        "test-config: room_id_present=true canary_verified=true unlock_passphrase_stored=true"
    );
    exit(0);
}

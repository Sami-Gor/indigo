//! Test-homeserver state preparation (`cargo xtask homeserver prepare`) and
//! untrusted-CA certificate generation (`cargo xtask homeserver make-certs`).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};

use crate::homeserver::realpath_nonstrict;

const USAGE: &str = "usage: cargo xtask homeserver prepare [-h] --repo-root REPO_ROOT --state-dir\n                                  STATE_DIR\n                                  [--implementation {synapse,conduit}]\n                                  [--name NAME] [--http-port HTTP_PORT]\n                                  [--tls-port TLS_PORT]\n                                  [--bind-address BIND_ADDRESS] [--force]";

const HELP: &str = "usage: cargo xtask homeserver prepare [-h] --repo-root REPO_ROOT --state-dir\n                                  STATE_DIR\n                                  [--implementation {synapse,conduit}]\n                                  [--name NAME] [--http-port HTTP_PORT]\n                                  [--tls-port TLS_PORT]\n                                  [--bind-address BIND_ADDRESS] [--force]\n\nPrepare ephemeral state for a throwaway Synapse or Conduit test homeserver.\n\nEverything is generated fresh, under an ignored `build/` path (default\nbuild/tmp/test-homeserver), with mode 0700 on the directory and 0600 on\ncredential/key/config files:\n\n  - random throwaway account username and password (credentials.json, 0600)\n  - random server secrets (registration_shared_secret, macaroon_secret_key,\n    form_secret), written only into the homeserver config (0600)\n  - a local test CA and a server certificate with SAN DNS:<server-name>\n  - homeserver config for Synapse (homeserver.yaml) or Conduit (conduit.toml)\n  - mapping.json: the VIOLET_NET_HOSTS entry the QEMU relay needs\n\nSecrets are never written to stdout/stderr or passed on a command line. Only\nnon-secret paths, the server name, ports and the mapping are printed.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --repo-root REPO_ROOT\n  --state-dir STATE_DIR\n  --implementation {synapse,conduit}\n  --name NAME\n  --http-port HTTP_PORT\n  --tls-port TLS_PORT\n  --bind-address BIND_ADDRESS\n                        homeserver listener bind address (use 0.0.0.0 only\n                        inside a container whose published port is loopback-\n                        only)\n  --force               replace an existing state directory\n";

fn arg_error(msg: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("cargo xtask homeserver prepare: error: {msg}");
    exit(2)
}

fn fail(msg: &str) -> ! {
    eprintln!("prepare: error: {msg}");
    exit(1)
}

fn lossy(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

extern "C" {
    #[link_name = "umask"]
    fn libc_umask(mask: u32) -> u32;
}

fn urandom(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let mut f =
        fs::File::open("/dev/urandom").unwrap_or_else(|e| fail(&format!("/dev/urandom: {e}")));
    std::io::Read::read_exact(&mut f, &mut buf)
        .unwrap_or_else(|e| fail(&format!("/dev/urandom: {e}")));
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

/// json.dumps(str(value)) for the strings used here.
fn q(value: &str) -> String {
    let mut s = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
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

fn write_private(path: &Path, data: &str, mode: u32) {
    let tmp = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", lossy(path))));
    f.write_all(data.as_bytes())
        .unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", lossy(path))));
    drop(f);
    chmod(&tmp, mode);
    fs::rename(&tmp, path).unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", lossy(path))));
}

fn run_openssl(args: &[String]) {
    let out = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            fail(&format!("openssl {} failed: {}", args[0], err.trim()));
        }
        Err(e) => fail(&format!(
            "[Errno {}] {}: 'openssl'",
            e.raw_os_error().unwrap_or(0),
            std::io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(0))
                .to_string()
                .split(" (os error")
                .next()
                .unwrap_or("")
        )),
    }
}

fn s(v: &Path) -> String {
    lossy(v)
}

/// Create the throwaway local CA and server certificate (SAN DNS:name).
///
/// Validity is backdated (2020-01-01 to 2035-01-01 UTC) via `openssl ca` so a
/// guest whose wall clock starts before SNTP sync accepts the certificate
/// instead of failing with "certificate not valid yet"; the handset's date and
/// the host date both fall inside the window. `ca_cn` lets the Stage 3
/// untrusted-CA test use a distinct CA whose rejection is specifically due to
/// the unknown issuer, not clock validity.
pub(crate) fn make_certificates(
    state: &Path,
    name: &str,
    ca_cn: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = state.join("ca-key.pem");
    let ca_pem = state.join("ca.pem");
    let server_key = state.join("server-key.pem");
    let server_csr = state.join("server.csr");
    let server_ext = state.join("server.ext");
    let server_pem = state.join("server.pem");
    let work = state.join("ca-work");
    if work.exists() {
        let _ = fs::remove_dir_all(&work);
    }
    mkdir_700(&work);
    mkdir_700(&work.join("newcerts"));
    write_private(&work.join("index.txt"), "", 0o600);
    write_private(&work.join("serial"), "1000\n", 0o600);
    let ca_key_work = work.join("ca.key");
    let ca_csr = work.join("ca.csr");
    let ca_pem_work = work.join("ca.pem");
    let ca_cnf = work.join("ca.cnf");
    write_private(
        &ca_cnf,
        &format!(
            "[ca]\n\
             default_ca = CA_default\n\
             [CA_default]\n\
             dir = {dir}\n\
             database = $dir/index.txt\n\
             serial = $dir/serial\n\
             new_certs_dir = $dir/newcerts\n\
             certificate = $dir/ca.pem\n\
             private_key = $dir/ca.key\n\
             default_md = sha256\n\
             policy = policy_any\n\
             unique_subject = no\n\
             [policy_any]\n\
             commonName = supplied\n\
             [ca_ext]\n\
             basicConstraints = critical,CA:TRUE\n\
             keyUsage = critical,keyCertSign,cRLSign\n\
             subjectKeyIdentifier = hash\n\
             authorityKeyIdentifier = keyid:always\n",
            dir = s(&work),
        ),
        0o600,
    );
    let startdate = "20200101000000Z";
    let enddate = "20350101000000Z";
    let v = |x: &str| x.to_string();

    run_openssl(&[
        v("ecparam"),
        v("-name"),
        v("prime256v1"),
        v("-genkey"),
        v("-noout"),
        v("-out"),
        s(&ca_key_work),
    ]);
    chmod(&ca_key_work, 0o600);
    run_openssl(&[
        v("req"),
        v("-new"),
        v("-sha256"),
        v("-key"),
        s(&ca_key_work),
        v("-subj"),
        format!("/CN={ca_cn}"),
        v("-out"),
        s(&ca_csr),
    ]);
    run_openssl(&[
        v("ca"),
        v("-batch"),
        v("-selfsign"),
        v("-config"),
        s(&ca_cnf),
        v("-keyfile"),
        s(&ca_key_work),
        v("-in"),
        s(&ca_csr),
        v("-out"),
        s(&ca_pem_work),
        v("-startdate"),
        v(startdate),
        v("-enddate"),
        v(enddate),
        v("-extensions"),
        v("ca_ext"),
    ]);
    chmod(&ca_pem_work, 0o644);
    fs::copy(&ca_key_work, &ca_key)
        .unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", lossy(&ca_key))));
    chmod(&ca_key, 0o600);
    fs::copy(&ca_pem_work, &ca_pem)
        .unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", lossy(&ca_pem))));
    chmod(&ca_pem, 0o644);

    run_openssl(&[
        v("ecparam"),
        v("-name"),
        v("prime256v1"),
        v("-genkey"),
        v("-noout"),
        v("-out"),
        s(&server_key),
    ]);
    chmod(&server_key, 0o600);
    run_openssl(&[
        v("req"),
        v("-new"),
        v("-sha256"),
        v("-key"),
        s(&server_key),
        v("-subj"),
        format!("/CN={name}"),
        v("-out"),
        s(&server_csr),
    ]);
    write_private(
        &server_ext,
        &format!(
            "subjectAltName=DNS:{name}\n\
             basicConstraints=CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\n\
             subjectKeyIdentifier=hash\n\
             authorityKeyIdentifier=keyid,issuer\n"
        ),
        0o600,
    );
    write_private(&work.join("serial"), "1001\n", 0o600);
    run_openssl(&[
        v("ca"),
        v("-batch"),
        v("-config"),
        s(&ca_cnf),
        v("-in"),
        s(&server_csr),
        v("-out"),
        s(&server_pem),
        v("-startdate"),
        v(startdate),
        v("-enddate"),
        v(enddate),
        v("-extfile"),
        s(&server_ext),
    ]);
    chmod(&server_pem, 0o644);
    for leftover in [&server_csr, &server_ext] {
        let _ = fs::remove_file(leftover);
    }
    let _ = fs::remove_dir_all(&work);
    (ca_pem, server_pem, server_key)
}

const MAKE_CERTS_USAGE: &str =
    "usage: cargo xtask homeserver make-certs --out-dir DIR --server-name NAME [--ca-cn CN]";
const MAKE_CERTS_HELP: &str = "Create a throwaway local CA and server certificate (SAN DNS:<name>)\nfor the Indigo test homeserver or the Stage 3 untrusted-CA proxy.\n\nValidity is backdated (2020-01-01 to 2035-01-01 UTC) so a guest whose wall\nclock is before SNTP sync accepts a trusted certificate and rejects an\nuntrusted one for its issuer, not its validity window. Only non-secret paths\nare printed; private keys are never printed.\n\n  cargo xtask homeserver make-certs --out-dir DIR --server-name NAME [--ca-cn CN]\n";

fn certs_arg_error(msg: &str) -> ! {
    eprintln!("{MAKE_CERTS_USAGE}");
    eprintln!("make-certs: error: {msg}");
    exit(2)
}

/// `cargo xtask homeserver make-certs`: generate a CA + server certificate in
/// `--out-dir` (must be under the repo's ignored `build/` tree).
pub fn make_certs(args: &[String]) {
    let mut out_dir: Option<String> = None;
    let mut server_name: Option<String> = None;
    let mut ca_cn = "Indigo local test homeserver CA".to_string();
    let mut i = 0;
    let mut unrecognized: Vec<String> = Vec::new();
    while i < args.len() {
        let a = args[i].clone();
        if a == "-h" || a == "--help" {
            print!("{MAKE_CERTS_HELP}");
            exit(0);
        }
        let (opt, inline) = match a.split_once('=') {
            Some((o, v)) if o.starts_with("--") => (o.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        if matches!(opt.as_str(), "--out-dir" | "--server-name" | "--ca-cn") {
            let v = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match args.get(i) {
                        Some(v) if !(v.starts_with('-') && v.len() > 1) => v.clone(),
                        _ => certs_arg_error(&format!("argument {opt}: expected one argument")),
                    }
                }
            };
            match opt.as_str() {
                "--out-dir" => out_dir = Some(v),
                "--server-name" => server_name = Some(v),
                _ => ca_cn = v,
            }
            i += 1;
            continue;
        }
        unrecognized.push(a);
        i += 1;
    }
    let mut missing = Vec::new();
    if out_dir.is_none() {
        missing.push("--out-dir");
    }
    if server_name.is_none() {
        missing.push("--server-name");
    }
    if !missing.is_empty() {
        certs_arg_error(&format!(
            "the following arguments are required: {}",
            missing.join(", ")
        ));
    }
    if !unrecognized.is_empty() {
        certs_arg_error(&format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        ));
    }
    unsafe {
        libc_umask(0o077);
    }
    let server_name = server_name.unwrap();
    validate_name(&server_name);
    let root = crate::repo_root();
    let out = under_build(&lossy(&root), &out_dir.unwrap());
    if !out.is_dir() {
        if let Err(e) = fs::create_dir_all(&out) {
            fail(&format!("cannot create {}: {e}", lossy(&out)));
        }
    }
    chmod(&out, 0o700);
    let (ca_pem, server_pem, server_key) = make_certificates(&out, &server_name, &ca_cn);
    println!("make-certs: out_dir={}", lossy(&out));
    println!("make-certs: ca_cert={}", lossy(&ca_pem));
    println!(
        "make-certs: server_cert={} server_key={}",
        lossy(&server_pem),
        lossy(&server_key)
    );
    println!("make-certs: ca_cn={ca_cn}");
    exit(0);
}

/// NAME_LABEL = ^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$
fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    if b.is_empty() || b.len() > 63 || !alnum(b[0]) {
        return false;
    }
    if b.len() == 1 {
        return true;
    }
    if !alnum(b[b.len() - 1]) {
        return false;
    }
    b[1..b.len() - 1].iter().all(|&c| alnum(c) || c == b'-')
}

/// Python repr() of a str, for the "invalid DNS label" message.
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
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if c == quote => {
                s.push('\\');
                s.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                s.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => s.push(c),
        }
    }
    s.push(quote);
    s
}

/// socket.inet_aton acceptance, approximated: 1-4 decimal parts.
fn inet_aton(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() > 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.bytes().all(|c| c.is_ascii_digit())
            && p.parse::<u64>().map(|n| n <= 0xffff_ffff).unwrap_or(false)
    })
}

fn validate_name(name: &str) {
    if name.len() > 253 {
        fail("server name is longer than 253 bytes");
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        fail("server name must be a dotted DNS name, e.g. indigo-hs.test");
    }
    for label in &labels {
        if !label_ok(label) {
            fail(&format!(
                "invalid DNS label in server name: {}",
                py_repr(label)
            ));
        }
    }
    let last = labels[labels.len() - 1];
    if !last.chars().any(|c| c.is_alphabetic()) {
        fail("the last label of the server name must not be numeric");
    }
    let lowered = name.to_lowercase();
    if lowered == "localhost" || lowered.ends_with(".localhost") {
        fail("server name must not be localhost (the guest resolver returns loopback, never a stand-in)");
    }
    if lowered.ends_with(".violet") {
        fail("server name must not end in .violet (the relay treats those as companion endpoints)");
    }
    if inet_aton(name) {
        fail("server name must not be an IPv4 address");
    }
}

fn under_build(repo_root: &str, state_dir: &str) -> PathBuf {
    let root = realpath_nonstrict(Path::new(repo_root));
    let target = realpath_nonstrict(Path::new(state_dir));
    let build = realpath_nonstrict(&root.join("build"));
    if !(target == build || target.starts_with(&build)) {
        fail(&format!(
            "state dir must be inside {} (ignored by git): {}",
            lossy(&build),
            lossy(&target)
        ));
    }
    if target == build {
        fail(&format!(
            "state dir must be a subdirectory of {}",
            lossy(&build)
        ));
    }
    target
}

fn synapse_config(
    state: &Path,
    name: &str,
    http_port: i64,
    secrets: &[String; 3],
    bind: &str,
) -> String {
    let media = state.join("media");
    let _ = fs::create_dir_all(&media);
    // mkdir(mode=0o700, exist_ok=True): mode applies only when created; umask 077 keeps it 0700.
    format!(
        "# Generated by cargo xtask homeserver prepare -- throwaway local test only.
server_name: {name}
public_baseurl: {baseurl}
pid_file: {pid}
signing_key_path: {signing}
media_store_path: {media}
listeners:
  - port: {http_port}
    type: http
    bind_addresses: [{bind}]
    tls: false
    x_forwarded: false
    resources:
      - names: [client]
        compress: false
database:
  name: sqlite3
  args:
    database: {db}
# Loopback-only throwaway server: open registration is enabled so the test
# script can create its ephemeral account via the Client-Server API. Never
# expose this listener or proxy to an untrusted network.
enable_registration: true
enable_registration_without_verification: true
registration_shared_secret: {reg}
macaroon_secret_key: {macaroon}
form_secret: {form}
report_stats: false
suppress_key_server_warning: true
serve_server_wellknown: false
url_preview_enabled: false
allow_public_rooms_over_federation: false
trusted_third_party_id_servers: []
max_upload_size: \"1M\"
enable_metrics: false
# Simplified Sliding Sync (MSC3575/MSC4186), endpoint
# POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync.
# Defaults to true on recent Synapse; set explicitly so the test config is
# self-documenting and works on versions where the default was false.
experimental_features:
  msc3575_enabled: true
# Loopback throwaway server: raise login rate limits so the test scripts
# (register, check, probe, test-config, second device) do not hit 429.
rc_login:
  address:
    per_second: 1000
    burst_count: 1000
  account:
    per_second: 1000
    burst_count: 1000
  failed_attempts:
    per_second: 1000
    burst_count: 1000
",
        name = q(name),
        baseurl = q(&format!("https://{name}/")),
        pid = q(&lossy(&state.join("synapse.pid"))),
        signing = q(&lossy(&state.join("synapse.signing.key"))),
        media = q(&lossy(&media)),
        bind = q(bind),
        db = q(&lossy(&state.join("homeserver.db"))),
        reg = q(&secrets[0]),
        macaroon = q(&secrets[1]),
        form = q(&secrets[2]),
    )
}

fn conduit_config(state: &Path, name: &str, http_port: i64, bind: &str) -> String {
    format!(
        "# Generated by cargo xtask homeserver prepare -- throwaway local test only.
# Keys follow Conduit 0.8-style configs; adjust for another Conduit/conduwuit
# version if it expects a different key name (see the runbook).
[global]
server_name = {name}
database_path = {db}
port = {http_port}
address = {bind}
allow_registration = true
allow_federation = false
allow_check_for_updates = false
trusted_servers = []
max_request_size = 2000000
",
        name = q(name),
        db = q(&lossy(&state.join("conduit.db"))),
        bind = q(bind),
    )
}

/// argparse's int(): accepts optional sign, digits, surrounding whitespace.
fn py_int(v: &str) -> Option<i64> {
    let t = v.trim();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: i64 = digits.parse().ok()?;
    Some(if neg { -n } else { n })
}

/// Path.mkdir(parents=True, mode=0o700): parents get the default mode & umask.
fn mkdir_p_700(p: &Path) {
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            if let Err(e) = fs::create_dir_all(parent) {
                fail(&format!(
                    "[Errno {}] {}: '{}'",
                    e.raw_os_error().unwrap_or(0),
                    e.to_string().split(" (os error").next().unwrap_or(""),
                    lossy(parent)
                ));
            }
        }
    }
    if !p.is_dir() {
        mkdir_700(p);
    }
}

fn mkdir_700(p: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    if let Err(e) = fs::DirBuilder::new().mode(0o700).create(p) {
        fail(&format!(
            "[Errno {}] {}: '{}'",
            e.raw_os_error().unwrap_or(0),
            e.to_string().split(" (os error").next().unwrap_or(""),
            lossy(p)
        ));
    }
}

pub fn prepare(args: &[String]) {
    let mut repo_root: Option<String> = None;
    let mut state_dir: Option<String> = None;
    let mut implementation = "synapse".to_string();
    let mut name = "indigo-hs.test".to_string();
    let mut http_port_s = "8008".to_string();
    let mut tls_port_s = "8448".to_string();
    let mut bind = "127.0.0.1".to_string();
    let mut force = false;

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
        let takes_value = matches!(
            opt.as_str(),
            "--repo-root"
                | "--state-dir"
                | "--implementation"
                | "--name"
                | "--http-port"
                | "--tls-port"
                | "--bind-address"
        );
        if takes_value {
            let v = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match args.get(i) {
                        // argparse: a following option-looking argument does not
                        // count as the value (negative numbers excepted).
                        Some(v) if !(v.starts_with('-') && v.len() > 1 && py_int(v).is_none()) => {
                            v.clone()
                        }
                        _ => arg_error(&format!("argument {opt}: expected one argument")),
                    }
                }
            };
            match opt.as_str() {
                "--repo-root" => repo_root = Some(v),
                "--state-dir" => state_dir = Some(v),
                "--implementation" => {
                    if v != "synapse" && v != "conduit" {
                        arg_error(&format!("argument --implementation: invalid choice: {} (choose from 'synapse', 'conduit')", py_repr(&v)));
                    }
                    implementation = v;
                }
                "--name" => name = v,
                "--http-port" => http_port_s = v,
                "--tls-port" => tls_port_s = v,
                _ => bind = v,
            }
            i += 1;
            continue;
        }
        if opt == "--force" && inline.is_none() {
            force = true;
            i += 1;
            continue;
        }
        unrecognized.push(a);
        i += 1;
    }
    let mut missing = Vec::new();
    if repo_root.is_none() {
        missing.push("--repo-root");
    }
    if state_dir.is_none() {
        missing.push("--state-dir");
    }
    if !missing.is_empty() {
        arg_error(&format!(
            "the following arguments are required: {}",
            missing.join(", ")
        ));
    }
    let http_port = py_int(&http_port_s).unwrap_or_else(|| {
        arg_error(&format!(
            "argument --http-port: invalid int value: {}",
            py_repr(&http_port_s)
        ))
    });
    let tls_port = py_int(&tls_port_s).unwrap_or_else(|| {
        arg_error(&format!(
            "argument --tls-port: invalid int value: {}",
            py_repr(&tls_port_s)
        ))
    });
    if !unrecognized.is_empty() {
        arg_error(&format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        ));
    }

    unsafe {
        libc_umask(0o077);
    }
    validate_name(&name);
    for (label, port) in [("http", http_port), ("tls", tls_port)] {
        if !(1..=65535).contains(&port) {
            fail(&format!("{label} port out of range: {port}"));
        }
    }
    if http_port == tls_port {
        fail("http and tls ports must differ");
    }

    let state = under_build(&repo_root.unwrap(), &state_dir.unwrap());
    if state.exists() {
        let nonempty = fs::read_dir(&state)
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
        if nonempty {
            if !force {
                fail(&format!(
                    "state dir {} is not empty; stop the server and pass --force or --purge first",
                    lossy(&state)
                ));
            }
            let _ = fs::remove_dir_all(&state);
        } else {
            let _ = fs::remove_dir(&state);
        }
    }
    mkdir_p_700(&state);
    chmod(&state, 0o700);

    let username = format!("throwaway_{}", token_hex(4));
    let password = token_urlsafe(24);
    let secrets = [token_urlsafe(48), token_urlsafe(48), token_urlsafe(48)];

    let (ca_pem, server_pem, server_key) =
        make_certificates(&state, &name, "Indigo local test homeserver CA");

    let creds = format!(
        "{{\n  \"base_url\": {base_url},\n  \"ca_cert\": {ca},\n  \"device_id\": \"INDIGO_TEST\",\n  \"http_host\": \"127.0.0.1\",\n  \"http_port\": {http_port},\n  \"implementation\": {imp},\n  \"mapping_file\": {mapping_file},\n  \"password\": {password},\n  \"server_name\": {server_name},\n  \"tls_port\": {tls_port},\n  \"username\": {username}\n}}\n",
        base_url = q(&format!("https://{name}/")),
        ca = q(&lossy(&ca_pem)),
        imp = q(&implementation),
        mapping_file = q(&lossy(&state.join("mapping.json"))),
        password = q(&password),
        server_name = q(&name),
        username = q(&username),
    );
    write_private(&state.join("credentials.json"), &creds, 0o600);
    let mapping = format!(
        "{{{}: {}}}\n",
        q(&name),
        q(&format!("127.0.0.1:{tls_port}"))
    );
    write_private(&state.join("mapping.json"), &mapping, 0o644);

    if implementation == "synapse" {
        write_private(
            &state.join("homeserver.yaml"),
            &synapse_config(&state, &name, http_port, &secrets, &bind),
            0o600,
        );
    } else {
        write_private(
            &state.join("conduit.toml"),
            &conduit_config(&state, &name, http_port, &bind),
            0o600,
        );
    }

    println!("prepare: state_dir={}", lossy(&state));
    println!("prepare: implementation={implementation}");
    println!("prepare: server_name={name}");
    println!("prepare: http={bind}:{http_port} tls=127.0.0.1:{tls_port}");
    println!("prepare: ca_cert={}", lossy(&ca_pem));
    println!(
        "prepare: server_cert={} server_key={}",
        lossy(&server_pem),
        lossy(&server_key)
    );
    println!("prepare: mapping={}", mapping.trim_end_matches('\n'));
    println!(
        "prepare: credentials_file={} (mode 0600; values not printed)",
        lossy(&state.join("credentials.json"))
    );
    let _ = env::args();
    exit(0);
}

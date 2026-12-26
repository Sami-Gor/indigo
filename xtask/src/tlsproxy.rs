//! TLS-terminating test proxy (`cargo xtask homeserver tls-proxy`).
//! Each connection is relayed by one thread that polls both directions.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};

const USAGE: &str = "usage: cargo xtask homeserver tls-proxy [-h] [--listen-host LISTEN_HOST]\n                                    [--listen-port LISTEN_PORT]\n                                    [--upstream-host UPSTREAM_HOST]\n                                    [--upstream-port UPSTREAM_PORT] --cert\n                                    CERT --key KEY [--server-name SERVER_NAME]";

const HELP_TAIL: &str = "\n\nMinimal TLS-terminating TCP proxy for the Indigo local test homeserver.\n\nThe guest only ever sees `https://<server_name>/...` (SNI and certificate\nvalidation use <server_name>). `tools/net_relay.py` maps that name to\n127.0.0.1:<tls-port> on this host; this proxy terminates TLS with the locally\ngenerated certificate (SAN DNS:<server_name>) and forwards the plain HTTP\nbytes to the homeserver, which listens on 127.0.0.1:<http-port>.\n\nSynapse and Conduit both run plain HTTP behind this proxy, so the same cert\nguidance applies to either implementation. Nothing about a request (headers,\npaths, bodies, tokens, passwords) is logged: only startup and generic socket\nerrors go to stderr. The script never reads credentials.\n\noptional arguments:\n  -h, --help            show this help message and exit\n  --listen-host LISTEN_HOST\n  --listen-port LISTEN_PORT\n  --upstream-host UPSTREAM_HOST\n  --upstream-port UPSTREAM_PORT\n  --cert CERT           server certificate PEM (SAN DNS:<server-name>)\n  --key KEY             server private key PEM (mode 0600)\n  --server-name SERVER_NAME\n                        only used in the startup log line\n";

fn arg_error(msg: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("cargo xtask homeserver tls-proxy: error: {msg}");
    std::process::exit(2)
}

fn log(msg: &str) {
    eprintln!("tls-proxy: {msg}");
}

static STOPPING: AtomicBool = AtomicBool::new(false);

extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
}

extern "C" fn on_stop(_sig: i32) {
    STOPPING.store(true, Ordering::SeqCst);
}

fn py_int(v: &str) -> Option<i64> {
    let t = v.trim();
    let (neg, d) = match t.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: i64 = d.parse().ok()?;
    Some(if neg { -n } else { n })
}

fn would_block(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

fn flush_tls(conn: &mut ServerConnection, sock: &mut TcpStream) -> bool {
    while conn.wants_write() {
        match conn.write_tls(sock) {
            Ok(_) => {}
            Err(e) if would_block(&e) => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return false,
        }
    }
    true
}

fn handle(mut client: TcpStream, cfg: Arc<ServerConfig>, up_host: String, up_port: u16) {
    let mut conn = match ServerConnection::new(cfg) {
        Ok(c) => c,
        Err(_) => return,
    };
    // Handshake (blocking).
    while conn.is_handshaking() {
        match conn.complete_io(&mut client) {
            Ok(_) => {}
            Err(e) => {
                let kind = if e.kind() == ErrorKind::UnexpectedEof {
                    "SSLEOFError"
                } else {
                    "SSLError"
                };
                log(&format!("connection closed: {kind}"));
                return;
            }
        }
    }
    let mut up = match TcpStream::connect((up_host.as_str(), up_port)) {
        Ok(u) => u,
        Err(e) => {
            let kind = if e.kind() == ErrorKind::ConnectionRefused {
                "ConnectionRefusedError"
            } else {
                "OSError"
            };
            log(&format!("connection closed: {kind}"));
            return;
        }
    };
    let _ = client.set_nonblocking(true);
    let _ = up.set_nonblocking(true);

    let mut client_eof = false; // no more plaintext from the TLS client
    let mut up_eof = false; // upstream closed its write side
    let mut buf = [0u8; 16384];
    loop {
        let mut progressed = false;

        // TLS client -> upstream
        if !client_eof {
            match conn.read_tls(&mut client) {
                Ok(0) => {
                    client_eof = true;
                    let _ = up.shutdown(Shutdown::Write);
                    progressed = true;
                }
                Ok(_) => {
                    progressed = true;
                    if conn.process_new_packets().is_err() {
                        client_eof = true;
                        let _ = up.shutdown(Shutdown::Write);
                    }
                }
                Err(e) if would_block(&e) => {}
                Err(_) => {
                    client_eof = true;
                    let _ = up.shutdown(Shutdown::Write);
                }
            }
            loop {
                match conn.reader().read(&mut buf) {
                    Ok(0) => {
                        if !client_eof {
                            client_eof = true;
                            let _ = up.shutdown(Shutdown::Write);
                        }
                        break;
                    }
                    Ok(n) => {
                        progressed = true;
                        let _ = up.set_nonblocking(false);
                        let ok = up.write_all(&buf[..n]).is_ok();
                        let _ = up.set_nonblocking(true);
                        if !ok {
                            up_eof = true;
                            break;
                        }
                    }
                    Err(e) if would_block(&e) => break,
                    Err(_) => break,
                }
            }
        }

        // upstream -> TLS client
        if !up_eof {
            match up.read(&mut buf) {
                Ok(0) => {
                    up_eof = true;
                    conn.send_close_notify();
                    flush_tls(&mut conn, &mut client);
                    let _ = client.shutdown(Shutdown::Write);
                    progressed = true;
                }
                Ok(n) => {
                    progressed = true;
                    if conn.writer().write_all(&buf[..n]).is_err()
                        || !flush_tls(&mut conn, &mut client)
                    {
                        client_eof = true;
                    }
                }
                Err(e) if would_block(&e) => {}
                Err(_) => {
                    up_eof = true;
                    let _ = client.shutdown(Shutdown::Write);
                }
            }
        }

        if client_eof && up_eof {
            break;
        }
        if !progressed {
            thread::sleep(Duration::from_millis(2));
        }
    }
    let _ = client.shutdown(Shutdown::Both);
    let _ = up.shutdown(Shutdown::Both);
}

pub fn tls_proxy(args: &[String]) {
    let mut listen_host = "127.0.0.1".to_string();
    let mut listen_port_s = "8448".to_string();
    let mut up_host = "127.0.0.1".to_string();
    let mut up_port_s = "8008".to_string();
    let mut cert: Option<String> = None;
    let mut key: Option<String> = None;
    let mut server_name = String::new();
    let mut i = 0;
    let mut unrecognized = Vec::new();
    while i < args.len() {
        let a = args[i].clone();
        if a == "-h" || a == "--help" {
            print!("{USAGE}{HELP_TAIL}");
            std::process::exit(0);
        }
        let (opt, inline) = match a.split_once('=') {
            Some((o, v)) if o.starts_with("--") => (o.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        if matches!(
            opt.as_str(),
            "--listen-host"
                | "--listen-port"
                | "--upstream-host"
                | "--upstream-port"
                | "--cert"
                | "--key"
                | "--server-name"
        ) {
            let v = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match args.get(i) {
                        Some(v) if !(v.starts_with('-') && v.len() > 1 && py_int(v).is_none()) => {
                            v.clone()
                        }
                        _ => arg_error(&format!("argument {opt}: expected one argument")),
                    }
                }
            };
            match opt.as_str() {
                "--listen-host" => listen_host = v,
                "--listen-port" => listen_port_s = v,
                "--upstream-host" => up_host = v,
                "--upstream-port" => up_port_s = v,
                "--cert" => cert = Some(v),
                "--key" => key = Some(v),
                _ => server_name = v,
            }
            i += 1;
            continue;
        }
        unrecognized.push(a);
        i += 1;
    }
    let mut missing = Vec::new();
    if cert.is_none() {
        missing.push("--cert");
    }
    if key.is_none() {
        missing.push("--key");
    }
    if !missing.is_empty() {
        arg_error(&format!(
            "the following arguments are required: {}",
            missing.join(", ")
        ));
    }
    let listen_port = py_int(&listen_port_s).unwrap_or_else(|| {
        arg_error(&format!(
            "argument --listen-port: invalid int value: '{listen_port_s}'"
        ))
    });
    let up_port = py_int(&up_port_s).unwrap_or_else(|| {
        arg_error(&format!(
            "argument --upstream-port: invalid int value: '{up_port_s}'"
        ))
    });
    if !unrecognized.is_empty() {
        arg_error(&format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        ));
    }
    if !(1..=65535).contains(&listen_port) || !(1..=65535).contains(&up_port) {
        arg_error("ports must be 1..65535");
    }
    if listen_host != "127.0.0.1" {
        log("warning: listening on a non-loopback address; this proxy is for throwaway tests only");
    }
    let cert_path = cert.unwrap();
    let key_path = key.unwrap();
    let certs: Vec<CertificateDer<'static>> = match CertificateDer::pem_file_iter(&cert_path) {
        Ok(it) => it.filter_map(|c| c.ok()).collect(),
        Err(_) => {
            eprintln!("FileNotFoundError: [Errno 2] No such file or directory");
            std::process::exit(1);
        }
    };
    let key = match PrivateKeyDer::from_pem_file(&key_path) {
        Ok(k) => k,
        Err(_) => {
            eprintln!("FileNotFoundError: [Errno 2] No such file or directory");
            std::process::exit(1);
        }
    };
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocols")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap_or_else(|e| {
            eprintln!("ssl.SSLError: {e}");
            std::process::exit(1);
        });
    let cfg = Arc::new(cfg);
    let listener =
        TcpListener::bind((listen_host.as_str(), listen_port as u16)).unwrap_or_else(|e| {
            eprintln!("OSError: {e}");
            std::process::exit(1);
        });
    let _ = listener.set_nonblocking(true);
    unsafe {
        signal(15, on_stop as *const () as usize);
        signal(2, on_stop as *const () as usize);
    }
    let label = if server_name.is_empty() {
        String::new()
    } else {
        format!(" ({server_name})")
    };
    log(&format!("listening on {listen_host}:{listen_port} -> {up_host}:{up_port}{label}; TLS terminated, request data not logged"));
    while !STOPPING.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((client, _)) => {
                let _ = client.set_nonblocking(false);
                let cfg = cfg.clone();
                let h = up_host.clone();
                thread::spawn(move || handle(client, cfg, h, up_port as u16));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
            Err(_) => {
                if STOPPING.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
    }
    std::process::exit(0);
}

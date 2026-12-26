//! Stage 0 proof-of-life probe for Indigo on VioletOS (AArch64).
//!
//! It exercises only the four Stage 0 guest checks, in order:
//!   1. `getrandom(2)` (and `/dev/urandom` as a smoke comparison);
//!   2. a bounded UDP DNS A query to VioletOS's resolver at 10.0.0.53;
//!   3. a TCP connection with a bounded deadline;
//!   4. a certificate-validated TLS 1.3 handshake (bundled webpki roots) and
//!      an HTTP/1.1 GET of `/_matrix/client/versions`, requiring HTTP 200.
//!
//! Every stage has an explicit non-zero failure exit code and a bounded
//! deadline. The RNG checks are smoke tests only: they say nothing about the
//! entropy provenance of VioletOS's HMAC_DRBG seed (see SYSCALLS.md and
//! THREAT_MODEL.md).
//!
//! No OlmMachine, Sliding Sync, SQLite or UI code lives here.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};

use indigo_net::{dns, http};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MATRIX_HOST: &str = "matrix.org";
const MATRIX_PATH: &str = "/_matrix/client/versions";
const NAMESERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HTTP_RESPONSE: usize = 256 * 1024;

// Explicit failure codes (returned as the process exit status).
const E_RNG_GETRANDOM: u8 = 10;
const E_RNG_URANDOM: u8 = 11;
const E_RNG_BAD_OUTPUT: u8 = 12;
const E_DNS_REQUEST: u8 = 20;
const E_DNS_TIMEOUT: u8 = 21;
const E_DNS_RESPONSE: u8 = 22;
const E_DNS_NO_A: u8 = 23;
const E_TCP_CONNECT: u8 = 30;
const E_TLS_CONFIG: u8 = 31;
const E_TLS_HANDSHAKE: u8 = 32;
const E_TLS_VERSION: u8 = 33;
const E_HTTP_WRITE: u8 = 40;
const E_HTTP_READ: u8 = 41;
const E_HTTP_STATUS: u8 = 42;
const E_HTTP_MALFORMED: u8 = 43;

fn fail(stage: &str, code: u8, detail: impl AsRef<str>) -> ExitCode {
    println!(
        "indigo-probe: stage={} result=fail exit={} detail={}",
        stage,
        code,
        detail.as_ref()
    );
    ExitCode::from(code)
}

fn main() -> ExitCode {
    println!(
        "indigo-probe: stage=start arch=aarch64 host={}",
        MATRIX_HOST
    );

    // 1. getrandom(2). A smoke check: two independent 32-byte draws, non-zero,
    //    and not equal. This does not establish seed provenance.
    let mut rng_a = [0u8; 32];
    let mut rng_b = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut rng_a) {
        return fail("getrandom", E_RNG_GETRANDOM, format!("errno/error={e}"));
    }
    if let Err(e) = getrandom::fill(&mut rng_b) {
        return fail(
            "getrandom",
            E_RNG_GETRANDOM,
            format!("second call error={e}"),
        );
    }
    let zero = |b: &[u8; 32]| b.iter().all(|&x| x == 0);
    if zero(&rng_a) || zero(&rng_b) || rng_a == rng_b {
        return fail("getrandom", E_RNG_BAD_OUTPUT, "zero or repeated output");
    }
    println!(
        "indigo-probe: stage=getrandom result=ok bytes=32 distinct=true first8={:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        rng_a[0], rng_a[1], rng_a[2], rng_a[3], rng_a[4], rng_a[5], rng_a[6], rng_a[7]
    );

    let mut urandom = [0u8; 32];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut urandom)) {
        Ok(()) => {
            if zero(&urandom) || urandom == rng_a || urandom == rng_b {
                return fail("urandom", E_RNG_BAD_OUTPUT, "zero or repeated output");
            }
            println!("indigo-probe: stage=urandom result=ok bytes=32 distinct=true");
        }
        Err(e) => return fail("urandom", E_RNG_URANDOM, format!("open/read error={e}")),
    }

    // 2. DNS: a bounded A-record query to the resolver named in /etc/resolv.conf.
    let dns_deadline = Instant::now() + DNS_TIMEOUT;
    let ip = match dns_query_a(NAMESERVER, MATRIX_HOST, dns_deadline) {
        Ok(ip) => ip,
        Err((code, why)) => return fail("dns", code, why),
    };
    let standin = ip.octets()[0] == 198 && (ip.octets()[1] & 0xfe) == 18;
    println!(
        "indigo-probe: stage=dns result=ok host={} ip={} standin={}",
        MATRIX_HOST, ip, standin
    );

    // 3. TCP connect with a bounded timeout to the address the resolver returned.
    let addr = SocketAddr::new(IpAddr::V4(ip), 443);
    let mut tcp = match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return fail("tcp", E_TCP_CONNECT, format!("connect {} error={e}", addr)),
    };
    let _ = tcp.set_nodelay(true);
    println!("indigo-probe: stage=tcp result=ok peer={}", addr);

    // 4. Certificate-validated TLS 1.3 with bundled webpki roots.
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = match rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map(|b| b.with_root_certificates(roots).with_no_client_auth())
    {
        Ok(c) => c,
        Err(e) => return fail("tls", E_TLS_CONFIG, format!("config error={e}")),
    };
    let server_name = match rustls::pki_types::ServerName::try_from(MATRIX_HOST) {
        Ok(n) => n,
        Err(e) => return fail("tls", E_TLS_CONFIG, format!("server name error={e}")),
    };
    let mut conn = match rustls::ClientConnection::new(Arc::new(config), server_name) {
        Ok(c) => c,
        Err(e) => return fail("tls", E_TLS_CONFIG, format!("connection error={e}")),
    };
    let tls_deadline = Instant::now() + TLS_TIMEOUT;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    while conn.is_handshaking() {
        if Instant::now() >= tls_deadline {
            return fail("tls", E_TLS_HANDSHAKE, "handshake deadline exceeded");
        }
        if let Err(e) = conn.complete_io(&mut tcp) {
            return fail("tls", E_TLS_HANDSHAKE, format!("handshake IO error={e}"));
        }
    }
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let version = tls.conn.protocol_version();
    if version != Some(rustls::ProtocolVersion::TLSv1_3) {
        return fail(
            "tls",
            E_TLS_VERSION,
            format!("negotiated version={version:?}"),
        );
    }
    let cipher = tls
        .conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_string());
    println!(
        "indigo-probe: stage=tls result=ok version=TLSv1.3 cipher={} cert_verified=true",
        cipher
    );

    // 5. HTTP/1.1 GET /_matrix/client/versions: require HTTP 200.
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: indigo-probe/0.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        MATRIX_PATH, MATRIX_HOST
    );
    if let Err(e) = tls.write_all(request.as_bytes()).and_then(|_| tls.flush()) {
        return fail("http", E_HTTP_WRITE, format!("write error={e}"));
    }
    let http_deadline = Instant::now() + HTTP_TIMEOUT;
    let _ = tls.sock.set_read_timeout(Some(HTTP_TIMEOUT));
    let parsed = match http::read_and_parse_response(
        &mut tls,
        MAX_HTTP_RESPONSE,
        MAX_HTTP_RESPONSE,
        http_deadline,
    ) {
        Ok(p) => p,
        Err(e)
            if matches!(
                e,
                http::HttpError::Timeout
                    | http::HttpError::ReadFailed
                    | http::HttpError::UnexpectedEof
                    | http::HttpError::TooLarge(_)
            ) =>
        {
            return fail("http", E_HTTP_READ, e.as_str())
        }
        Err(e) => return fail("http", E_HTTP_MALFORMED, e.as_str()),
    };
    if parsed.status != 200 {
        return fail("http", E_HTTP_STATUS, format!("status={}", parsed.status));
    }
    let body = parsed.body.as_slice();
    let has_versions = std::str::from_utf8(body).is_ok_and(|s| s.contains("\"versions\""));
    if !has_versions {
        return fail("http", E_HTTP_MALFORMED, "200 body lacks \"versions\"");
    }
    println!(
        "indigo-probe: stage=http result=ok status=200 path={} body_bytes={} has_versions=true",
        MATRIX_PATH,
        body.len()
    );

    // Isolation observations for the Phase 1 gate (not Stage 0 pass criteria):
    // - a worker thread in this app can still open a network socket (the
    //   VioletOS capability policy is keyed to the app slot/owner, not a thread);
    // - same-app loopback UDP works, while cross-app reach needs `serve: apps`
    //   and an AF_INET socket of its own, which itself requires `caps: net`.
    let worker_net = std::thread::spawn(|| UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).is_ok())
        .join()
        .unwrap_or(false);
    let loopback = (|| -> bool {
        let Ok(sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) else {
            return false;
        };
        let Ok(addr) = sock.local_addr() else {
            return false;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
        if sock.send_to(b"indigo-ipc", addr).is_err() {
            return false;
        }
        let mut buf = [0u8; 16];
        matches!(sock.recv_from(&mut buf), Ok((n, _)) if &buf[..n] == b"indigo-ipc")
    })();
    println!(
        "indigo-probe: stage=isolation worker_net_allowed={} same_app_loopback={} cap_scope=per_app",
        worker_net, loopback
    );
    println!("indigo-probe: done exit=0");
    ExitCode::SUCCESS
}

/// Resolve `host`'s first IPv4 A record with a bounded deadline, using a
/// direct UDP DNS query to VioletOS's resolver address.
fn dns_query_a(server: Ipv4Addr, host: &str, deadline: Instant) -> Result<Ipv4Addr, (u8, String)> {
    let (id, q) = dns::build_random_query(host, dns::TYPE_A)
        .map_err(|e| (E_DNS_REQUEST, e.as_str().to_string()))?;
    let resolver = SocketAddr::new(IpAddr::V4(server), 53);
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|_| (E_DNS_REQUEST, "dns_bind".to_string()))?;
    sock.send_to(&q, resolver)
        .map_err(|_| (E_DNS_REQUEST, "dns_send".to_string()))?;

    let mut buf = [0u8; dns::MAX_RESPONSE];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err((E_DNS_TIMEOUT, "dns_deadline".to_string()));
        }
        let remaining = deadline - now;
        let _ = sock.set_read_timeout(Some(remaining));
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => match dns::parse_response_from(&buf[..n], from, resolver, id, &q) {
                Ok(answers) => {
                    return match answers.into_iter().find_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    }) {
                        Some(ip) => Ok(ip),
                        None => Err((E_DNS_NO_A, "dns_no_a".to_string())),
                    }
                }
                // Ignore packets from unexpected senders and keep waiting
                // until the deadline for the genuine resolver response.
                Err(dns::DnsError::UnexpectedSource) => continue,
                Err(e) => return Err((E_DNS_RESPONSE, e.as_str().to_string())),
            },
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err((E_DNS_TIMEOUT, "dns_timeout".to_string()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((E_DNS_REQUEST, "dns_recv".to_string())),
        }
    }
}

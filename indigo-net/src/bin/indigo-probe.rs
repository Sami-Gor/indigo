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
    println!("indigo-probe: stage={} result=fail exit={} detail={}", stage, code, detail.as_ref());
    ExitCode::from(code)
}

fn main() -> ExitCode {
    println!("indigo-probe: stage=start arch=aarch64 host={}", MATRIX_HOST);

    // 1. getrandom(2). A smoke check: two independent 32-byte draws, non-zero,
    //    and not equal. This does not establish seed provenance.
    let mut rng_a = [0u8; 32];
    let mut rng_b = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut rng_a) {
        return fail("getrandom", E_RNG_GETRANDOM, format!("errno/error={e}"));
    }
    if let Err(e) = getrandom::fill(&mut rng_b) {
        return fail("getrandom", E_RNG_GETRANDOM, format!("second call error={e}"));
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
    println!("indigo-probe: stage=dns result=ok host={} ip={} standin={}", MATRIX_HOST, ip, standin);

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
        return fail("tls", E_TLS_VERSION, format!("negotiated version={version:?}"));
    }
    let cipher = tls
        .conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_string());
    println!("indigo-probe: stage=tls result=ok version=TLSv1.3 cipher={} cert_verified=true", cipher);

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
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if Instant::now() >= http_deadline {
            return fail("http", E_HTTP_READ, "response deadline exceeded");
        }
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                if response.len() > MAX_HTTP_RESPONSE {
                    return fail("http", E_HTTP_MALFORMED, "response exceeds 256 KiB cap");
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::Interrupted) => continue,
            Err(e) => return fail("http", E_HTTP_READ, format!("read error={e}")),
        }
    }
    let status = match parse_http_status(&response) {
        Ok(code) => code,
        Err(e) => return fail("http", E_HTTP_MALFORMED, e),
    };
    if status != 200 {
        return fail("http", E_HTTP_STATUS, format!("status={status}"));
    }
    let body = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| &response[i + 4..])
        .unwrap_or(&[]);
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
        let Ok(sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) else { return false };
        let Ok(addr) = sock.local_addr() else { return false };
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
    let id: u16 = 0x4947;
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err((E_DNS_REQUEST, format!("invalid label in {host}")));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| (E_DNS_REQUEST, format!("bind error={e}")))?;
    sock.send_to(&q, SocketAddr::new(IpAddr::V4(server), 53))
        .map_err(|e| (E_DNS_REQUEST, format!("send error={e}")))?;

    let mut buf = [0u8; 1500];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err((E_DNS_TIMEOUT, "DNS deadline exceeded".to_string()));
        }
        let remaining = deadline - now;
        let _ = sock.set_read_timeout(Some(remaining));
        match sock.recv_from(&mut buf) {
            Ok((n, _from)) => match parse_dns_a(&buf[..n], id) {
                Ok(Some(ip)) => return Ok(ip),
                Ok(None) => return Err((E_DNS_NO_A, "DNS answer has no A record".to_string())),
                Err(e) => return Err((E_DNS_RESPONSE, e)),
            },
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err((E_DNS_TIMEOUT, "DNS read timed out".to_string()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err((E_DNS_REQUEST, format!("recv error={e}"))),
        }
    }
}

fn parse_dns_a(buf: &[u8], want_id: u16) -> Result<Option<Ipv4Addr>, String> {
    if buf.len() < 12 {
        return Err("DNS response shorter than header".to_string());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != want_id {
        return Err(format!("DNS id mismatch {id:#x}"));
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS response has QR=0".to_string());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("DNS rcode={rcode}"));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut at = 12usize;
    for _ in 0..qd {
        at = skip_name(buf, at)?;
        if at + 4 > buf.len() {
            return Err("DNS question truncated".to_string());
        }
        at += 4;
    }
    for _ in 0..an {
        at = skip_name(buf, at)?;
        if at + 10 > buf.len() {
            return Err("DNS answer header truncated".to_string());
        }
        let rtype = u16::from_be_bytes([buf[at], buf[at + 1]]);
        let class = u16::from_be_bytes([buf[at + 2], buf[at + 3]]);
        let rdlen = u16::from_be_bytes([buf[at + 8], buf[at + 9]]) as usize;
        at += 10;
        if at + rdlen > buf.len() {
            return Err("DNS answer data truncated".to_string());
        }
        if rtype == 1 && class == 1 && rdlen == 4 {
            return Ok(Some(Ipv4Addr::new(buf[at], buf[at + 1], buf[at + 2], buf[at + 3])));
        }
        at += rdlen;
    }
    Ok(None)
}

fn skip_name(buf: &[u8], mut at: usize) -> Result<usize, String> {
    let mut labels = 0usize;
    loop {
        if at >= buf.len() {
            return Err("DNS name truncated".to_string());
        }
        let len = buf[at];
        if len == 0 {
            return Ok(at + 1);
        }
        if len & 0xc0 == 0xc0 {
            if at + 1 >= buf.len() {
                return Err("DNS compression pointer truncated".to_string());
            }
            return Ok(at + 2);
        }
        if len & 0xc0 != 0 {
            return Err("DNS label has reserved bits".to_string());
        }
        at += 1 + len as usize;
        labels += 1;
        if labels > 128 || at > buf.len() {
            return Err("DNS name too long or truncated".to_string());
        }
    }
}

fn parse_http_status(resp: &[u8]) -> Result<u16, String> {
    let end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "no HTTP header terminator".to_string())?;
    let line_end = resp[..end]
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| "no HTTP status line".to_string())?;
    let line = std::str::from_utf8(&resp[..line_end]).map_err(|_| "status line not UTF-8".to_string())?;
    let mut parts = line.split_whitespace();
    let proto = parts.next().ok_or_else(|| "missing HTTP version".to_string())?;
    let code = parts.next().ok_or_else(|| "missing HTTP status".to_string())?;
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("unexpected HTTP version {proto}"));
    }
    code.parse::<u16>().map_err(|_| format!("bad HTTP status {code}"))
}

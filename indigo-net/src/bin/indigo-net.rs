//! Indigo net-worker binary (QEMU-only proof).
//!
//! Default build: Stage 2 Checkpoint 1 probe (egress-guard self-test,
//! capability-scoped IPC listener, protocol v3 full-duplex PING/PONG and
//! multi-chunk batch exchange with indigo-core).
//! Feature `stage1-proof`: the original Stage 1 proxy proof.
#![forbid(unsafe_code)]

#[cfg(feature = "stage1-proof")]
mod stage1 {
    use indigo_net::egress::{self, block_reason};
    use indigo_net::framing::{self, MAX_REQUEST_FRAME, MAX_RESPONSE_BODY, MAX_RESPONSE_FRAME};
    use indigo_net::http::{self, HttpError, MAX_HTTP_RESPONSE};
    use indigo_net::{dns, policy};
    use rustix::net::{accept_with, SocketFlags};
    use std::fs::{File, OpenOptions};
    use std::io::{BufReader, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const NAMESERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);
    const IPC_LISTEN: &str = "/dev/violet/ipc/listen/indigo-net";
    const MAX_IDENTITY_LINE: usize = 128;
    const DNS_TIMEOUT: Duration = Duration::from_secs(5);
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const TLS_TIMEOUT: Duration = Duration::from_secs(15);
    const HTTP_TIMEOUT: Duration = Duration::from_secs(20);

    const E_LISTEN: u8 = 70;
    const E_IDENTITY: u8 = 71;
    const E_FRAME: u8 = 72;
    const E_BLOCKED: u8 = 73;
    const E_DNS: u8 = 74;
    const E_CONNECT: u8 = 75;
    const E_TLS: u8 = 76;
    const E_HTTP: u8 = 77;
    const E_REDIRECT: u8 = 78;
    const E_WRITE: u8 = 79;

    // accept4 CLOEXEC on the AArch64 Linux guest; macOS host unit-test builds do
    // not expose Linux-only SocketFlags, so they accept with no extra flags.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ACCEPT_FLAGS: SocketFlags = SocketFlags::CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const ACCEPT_FLAGS: SocketFlags = SocketFlags::empty();

    fn fail(code: u8, detail: &str) -> ExitCode {
        println!("indigo-net: result=fail exit={code} detail={detail}");
        ExitCode::from(code)
    }

    enum FetchError {
        Blocked {
            target: String,
            resolved: Option<IpAddr>,
            reason: &'static str,
        },
        Dns(String),
        Connect(String),
        Tls(String),
        Http(String),
        Redirect {
            status: u16,
            location: Option<String>,
        },
    }

    struct FetchOk {
        status: u16,
        body: Zeroizing<Vec<u8>>,
        tls_version: String,
        peer: SocketAddr,
    }

    pub fn main() -> ExitCode {
        println!(
            "indigo-net: stage=start arch=aarch64 capability_net=present ipc_listen={IPC_LISTEN}"
        );

        // Egress guard self-test: private, loopback, link-local, CGNAT, multicast,
        // IPv6 local/mapped addresses are all blocked; public addresses are allowed.
        // VioletOS's runtime-resolver stand-in 198.18.0.0/15 is blocked in the
        // default/release build and allowed ONLY with the QEMU-only
        // `violetos-standin` feature enabled by the QEMU stage1 build script.
        let standin_allowed = egress::standin_allowed();
        let mut blocked_cases: Vec<&str> = vec![
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ];
        if !standin_allowed {
            // Default/release build must block RFC 2544 198.18.0.0/15.
            blocked_cases.push("198.18.0.5");
            blocked_cases.push("198.19.255.254");
        }
        let mut blocked_count = 0usize;
        for s in &blocked_cases {
            match s.parse::<IpAddr>() {
                Ok(ip) if egress::is_blocked_ip(ip) => blocked_count += 1,
                _ => return fail(E_BLOCKED, &format!("guard self-test missed {s}")),
            }
        }
        if egress::is_blocked_ip("1.1.1.1".parse().unwrap()) {
            return fail(E_BLOCKED, "guard self-test blocked a public address");
        }
        let standin_is_blocked = egress::is_blocked_ip("198.18.0.5".parse().unwrap());
        if standin_allowed == standin_is_blocked {
            return fail(
                E_BLOCKED,
                &format!("stand-in policy mismatch allowed={standin_allowed} blocked={standin_is_blocked}"),
            );
        }
        println!(
            "indigo-net: egress_guard_selftest blocked={blocked_count} loopback=blocked private=blocked linklocal=blocked public_allowed=true standin_allowed={standin_allowed}"
        );

        // Guest-visible egress denials: literal loopback/private/link-local and a
        // DNS resolution of localhost -> 127.0.0.1 (rebinding/loopback blocked
        // before any TCP connect).
        for target in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "localhost"] {
            match fetch_https(target, "/_matrix/client/versions", 443) {
                Err(FetchError::Blocked {
                    target,
                    resolved,
                    reason,
                }) => {
                    let resolved = resolved
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "none".to_string());
                    println!("indigo-net: egress_blocked target={target} resolved={resolved} reason={reason} connect_attempted=false");
                }
                Ok(_) => return fail(E_BLOCKED, &format!("egress guard allowed {target}")),
                Err(FetchError::Dns(e)) => return fail(E_DNS, &format!("{target}: {e}")),
                Err(_) => return fail(E_BLOCKED, &format!("{target} was not blocked")),
            }
        }

        // Listen on the capability-scoped IPC service; only the boot-image app
        // named indigo-net may open it, and its manifest accepts only indigo-core.
        let listener = match OpenOptions::new().read(true).write(true).open(IPC_LISTEN) {
            Ok(f) => f,
            Err(e) => return fail(E_LISTEN, &format!("open {IPC_LISTEN}: {e}")),
        };
        println!("indigo-net: listening path={IPC_LISTEN} service=indigo-net");
        // Return to Home so the script can launch indigo-core; this app stays
        // listening in the background (socket_wakes keeps it alive).
        if let Ok(mut sys) = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/violet/sys")
        {
            let _ = sys.write_all(b"home\n");
        }
        let accepted = match accept_with(&listener, ACCEPT_FLAGS) {
            Ok(fd) => File::from(fd),
            Err(e) => return fail(E_LISTEN, &format!("accept: {e}")),
        };
        let mut reader = BufReader::new(accepted);
        let mut ident = Vec::new();
        if let Err(e) = read_bounded_line(&mut reader, MAX_IDENTITY_LINE, &mut ident) {
            return fail(E_IDENTITY, &format!("identity line: {e}"));
        }
        // Explicit peer allow-list: only indigo-core may talk to indigo-net.
        let peer = match policy::check_peer_identity_line(&ident) {
            Ok(p) => p,
            Err(e) => return fail(E_IDENTITY, &format!("peer rejected: {e}")),
        };
        println!("indigo-net: peer={peer} identity=ok");
        let payload = match framing::read_frame(&mut reader, MAX_REQUEST_FRAME) {
            Ok(p) => p,
            Err(e) => return fail(E_FRAME, &format!("request frame: {e}")),
        };
        let (path, host) = match framing::decode_request(&payload) {
            Ok(v) => v,
            Err(e) => return fail(E_FRAME, &format!("request decode: {e}")),
        };
        if !policy::is_allowed_proxy_path(&path) {
            return fail(E_FRAME, &format!("proxy path allow-list rejects {path}"));
        }
        println!(
            "indigo-net: ipc_request path={path} host={host} frame_bytes={} bounded=true",
            payload.len() + 4
        );

        let ok = match fetch_https(&host, &path, 443) {
            Ok(v) => v,
            Err(FetchError::Blocked {
                target,
                resolved,
                reason,
            }) => {
                let resolved = resolved
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "none".to_string());
                return fail(
                    E_BLOCKED,
                    &format!("egress_blocked target={target} resolved={resolved} reason={reason}"),
                );
            }
            Err(FetchError::Dns(e)) => return fail(E_DNS, &e),
            Err(FetchError::Connect(e)) => return fail(E_CONNECT, &e),
            Err(FetchError::Tls(e)) => return fail(E_TLS, &e),
            Err(FetchError::Http(e)) => return fail(E_HTTP, &e),
            Err(FetchError::Redirect { status, location }) => {
                let location = location.unwrap_or_else(|| "none".to_string());
                return fail(
                    E_REDIRECT,
                    &format!("redirect refused status={status} location={location}"),
                );
            }
        };
        if ok.body.len() > MAX_RESPONSE_BODY {
            return fail(E_FRAME, "HTTP body exceeds bounded IPC response cap");
        }
        let response_payload = match framing::encode_response(ok.status, ok.body.as_slice()) {
            Ok(p) => p,
            Err(e) => return fail(E_FRAME, &format!("encode response: {e}")),
        };
        let mut out = reader.into_inner();
        if let Err(e) = framing::write_frame(&mut out, &response_payload, MAX_RESPONSE_FRAME) {
            return fail(E_WRITE, &format!("ipc response write: {e}"));
        }
        println!(
            "indigo-net: proxy status={} path={} host={} body_bytes={} tls={} peer={} egress_check=passed",
            ok.status,
            path,
            host,
            ok.body.len(),
            ok.tls_version,
            ok.peer
        );
        println!("indigo-net: done exit=0");
        ExitCode::SUCCESS
    }

    fn read_bounded_line<R: Read>(r: &mut R, max: usize, out: &mut Vec<u8>) -> std::io::Result<()> {
        loop {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            out.push(b[0]);
            if b[0] == b'\n' {
                return Ok(());
            }
            if out.len() >= max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeds bound",
                ));
            }
        }
    }

    /// Resolve once, validate EVERY A and AAAA answer against the egress guard,
    /// and return the single pinned IP. Never re-resolves after validation: the
    /// caller connects only to the returned IpAddr (a literal SocketAddr).
    fn resolve_guarded(host: &str) -> Result<IpAddr, FetchError> {
        egress::resolve_target(host, |h| {
            dns_query_all(NAMESERVER, h, Instant::now() + DNS_TIMEOUT)
        })
        .map_err(|e| match e {
            egress::ResolveError::InvalidHost => FetchError::Dns("invalid hostname".to_string()),
            egress::ResolveError::Dns(m) => FetchError::Dns(m),
            egress::ResolveError::Blocked { resolved, reason } => FetchError::Blocked {
                target: host.to_string(),
                resolved: Some(resolved),
                reason,
            },
        })
    }

    fn fetch_https(host: &str, path: &str, port: u16) -> Result<FetchOk, FetchError> {
        let ip = resolve_guarded(host)?;
        if let Some(reason) = block_reason(ip) {
            return Err(FetchError::Blocked {
                target: host.to_string(),
                resolved: Some(ip),
                reason,
            });
        }
        // Pin: connect only to the validated IP literal; host is never
        // re-resolved (TcpStream::connect_timeout takes SocketAddr, not &str).
        let addr = SocketAddr::new(ip, port);
        let mut tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .map_err(|e| FetchError::Connect(format!("connect {addr} error={e}")))?;
        let peer = tcp
            .peer_addr()
            .map_err(|e| FetchError::Connect(format!("peer_addr error={e}")))?;
        if peer.ip() != ip {
            return Err(FetchError::Connect(format!(
                "peer {} does not match pinned {ip}",
                peer.ip()
            )));
        }
        if let Some(reason) = block_reason(peer.ip()) {
            return Err(FetchError::Blocked {
                target: host.to_string(),
                resolved: Some(peer.ip()),
                reason,
            });
        }
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| FetchError::Tls(format!("config: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|e| FetchError::Tls(format!("server name: {e}")))?;
        let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| FetchError::Tls(format!("connection: {e}")))?;
        let tls_deadline = Instant::now() + TLS_TIMEOUT;
        while conn.is_handshaking() {
            if Instant::now() >= tls_deadline {
                return Err(FetchError::Tls("handshake deadline exceeded".to_string()));
            }
            conn.complete_io(&mut tcp)
                .map_err(|e| FetchError::Tls(format!("handshake IO: {e}")))?;
        }
        let version = conn.protocol_version();
        if version != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(FetchError::Tls(format!("negotiated version={version:?}")));
        }
        let tls_version = String::from("TLSv1.3");
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: indigo-net/0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(request.as_bytes())
            .and_then(|_| tls.flush())
            .map_err(|e| FetchError::Http(format!("request write: {e}")))?;
        let http_deadline = Instant::now() + HTTP_TIMEOUT;
        let _ = tls.sock.set_read_timeout(Some(HTTP_TIMEOUT));
        // Strict read+parse: a TLS UnexpectedEof (no close_notify) is tracked
        // and rejected for close-delimited bodies; Content-Length/chunked
        // bodies must be complete and exact.
        let parsed = match http::read_and_parse_response(
            &mut tls,
            MAX_HTTP_RESPONSE,
            MAX_RESPONSE_BODY,
            http_deadline,
        ) {
            Ok(p) => p,
            Err(HttpError::Redirect { status, location }) => {
                return Err(FetchError::Redirect { status, location });
            }
            Err(e) => return Err(FetchError::Http(e.as_str().to_string())),
        };
        Ok(FetchOk {
            status: parsed.status,
            body: parsed.body,
            tls_version,
            peer,
        })
    }

    /// Query one DNS record type (A or AAAA) against `server`; returns every
    /// answer of that type in wire order (an empty NOERROR response is Ok(vec![])).
    fn dns_query_type(
        server: Ipv4Addr,
        host: &str,
        qtype: u16,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, String> {
        let (id, q) = dns::build_random_query(host, qtype).map_err(|e| e.as_str().to_string())?;
        let resolver = SocketAddr::new(IpAddr::V4(server), 53);
        let sock =
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| "dns_bind".to_string())?;
        sock.send_to(&q, resolver)
            .map_err(|_| "dns_send".to_string())?;
        let mut buf = [0u8; dns::MAX_RESPONSE];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err("dns_deadline".to_string());
            }
            let _ = sock.set_read_timeout(Some(deadline - now));
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    match dns::parse_response_from(&buf[..n], from, resolver, id, &q) {
                        Ok(answers) => return Ok(answers),
                        // Ignore packets from unexpected senders; keep waiting for
                        // the genuine resolver response until the deadline.
                        Err(dns::DnsError::UnexpectedSource) => continue,
                        Err(e) => return Err(e.as_str().to_string()),
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err("dns_timeout".to_string());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("dns_recv".to_string()),
            }
        }
    }

    /// Query BOTH A and AAAA records and return all answers together, so the
    /// egress guard validates the complete answer set. Fails closed if either
    /// query fails; requires at least one answer overall.
    fn dns_query_all(
        server: Ipv4Addr,
        host: &str,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, String> {
        let mut out = dns_query_type(server, host, dns::TYPE_A, deadline)?;
        let v6 = dns_query_type(server, host, dns::TYPE_AAAA, deadline)?;
        out.extend(v6);
        if out.is_empty() {
            return Err("dns_no_answers".to_string());
        }
        Ok(out)
    }
}

#[cfg(all(feature = "cp1-proof", not(feature = "stage1-proof")))]
mod stage2_cp1 {
    use indigo_net::egress;
    use indigo_net::policy;
    use indigo_net::protocol::{self, Message, Reassembler};
    use rustix::net::{accept_with, SocketFlags};
    use std::fs::{File, OpenOptions};
    use std::io::{BufReader, Read, Write};
    use std::process::ExitCode;
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    const IPC_LISTEN: &str = "/dev/violet/ipc/listen/indigo-net";
    const MAX_IDENTITY_LINE: usize = 128;
    const CORE_PING_COUNT: u32 = 8;
    const NET_PING_IDS: [u32; 4] = [101, 102, 103, 104];
    const BATCH_BODY_LEN: usize = 20_000;
    const ACK_POS: &str = "pos-cp1-ack";

    const E_BLOCKED: u8 = 73;
    const E_LISTEN: u8 = 70;
    const E_IDENTITY: u8 = 71;
    const E_FRAME: u8 = 72;
    const E_WRITE: u8 = 79;
    const E_DUP: u8 = 80;
    const E_FULLDUPLEX: u8 = 81;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ACCEPT_FLAGS: SocketFlags = SocketFlags::CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const ACCEPT_FLAGS: SocketFlags = SocketFlags::empty();

    fn fail(code: u8, detail: &str) -> ExitCode {
        println!("indigo-net: result=fail exit={code} detail={detail}");
        ExitCode::from(code)
    }

    fn probe_batch_body(len: usize) -> Vec<u8> {
        let prefix = b"{\"probe\":\"indigo-cp1-batch\",\"pad\":\"";
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(prefix);
        if len > prefix.len() + 2 {
            body.resize(len - 2, b'a');
        }
        body.extend_from_slice(b"\"}");
        body.truncate(len);
        body
    }

    enum Inbound {
        Ping,
        Pong(u32),
        SyncAck { batch_id: u64, pos_ok: bool },
        SyncStop,
        Other,
        ReadFailed,
    }

    pub fn main() -> ExitCode {
        println!("indigo-net: stage2_cp1=start arch=aarch64 capability_net=present ipc_listen={IPC_LISTEN}");
        println!(
            "indigo-net: protocol_v3 max_frame_payload={} max_chunk_data={} version={}",
            protocol::MAX_FRAME_PAYLOAD,
            protocol::MAX_CHUNK_DATA,
            protocol::PROTOCOL_VERSION
        );

        // Egress guard self-test stays active in the Stage 2 build.
        let standin_allowed = egress::standin_allowed();
        let mut blocked_cases: Vec<&str> = vec![
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ];
        if !standin_allowed {
            blocked_cases.push("198.18.0.5");
            blocked_cases.push("198.19.255.254");
        }
        let mut blocked_count = 0usize;
        for s in &blocked_cases {
            match s.parse::<std::net::IpAddr>() {
                Ok(ip) if egress::is_blocked_ip(ip) => blocked_count += 1,
                _ => return fail(E_BLOCKED, "guard self-test missed a blocked case"),
            }
        }
        if egress::is_blocked_ip("1.1.1.1".parse().unwrap()) {
            return fail(E_BLOCKED, "guard self-test blocked a public address");
        }
        let standin_is_blocked = egress::is_blocked_ip("198.18.0.5".parse().unwrap());
        if standin_allowed == standin_is_blocked {
            return fail(E_BLOCKED, "stand-in policy mismatch");
        }
        println!(
            "indigo-net: egress_guard_selftest blocked={blocked_count} loopback=blocked private=blocked linklocal=blocked public_allowed=true standin_allowed={standin_allowed}"
        );

        let listener = match OpenOptions::new().read(true).write(true).open(IPC_LISTEN) {
            Ok(f) => f,
            Err(_) => return fail(E_LISTEN, "open ipc listener failed"),
        };
        println!("indigo-net: listening path={IPC_LISTEN} service=indigo-net");
        if let Ok(mut sys) = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/violet/sys")
        {
            let _ = sys.write_all(b"home\n");
        }
        let accepted = match accept_with(&listener, ACCEPT_FLAGS) {
            Ok(fd) => File::from(fd),
            Err(_) => return fail(E_LISTEN, "accept failed"),
        };
        // Dup the stream before wrapping the read side in BufReader so any
        // bytes buffered past the identity line stay with the reader thread.
        let reader_file = match accepted.try_clone() {
            Ok(f) => f,
            Err(_) => return fail(E_DUP, "ipc dup (try_clone) failed"),
        };
        let mut reader = BufReader::new(reader_file);
        let mut ident = Vec::new();
        if let Err(_) = read_bounded_line(&mut reader, MAX_IDENTITY_LINE, &mut ident) {
            return fail(E_IDENTITY, "identity line read failed");
        }
        let peer = match policy::check_peer_identity_line(&ident) {
            Ok(p) => p,
            Err(_) => return fail(E_IDENTITY, "peer rejected"),
        };
        println!("indigo-net: peer={peer} identity=ok");
        let writer = Arc::new(Mutex::new((accepted, protocol::SendSeq::new())));

        // Full-duplex protocol v3: a reader thread blocks on reads while this
        // thread writes; the reader replies PONG to core PINGs under the
        // shared writer lock concurrently with our own writes.
        let (tx, rx) = mpsc::channel::<Inbound>();
        let reader_writer = Arc::clone(&writer);
        thread::spawn(move || {
            let mut reader = reader;
            let mut reasm = Reassembler::new();
            loop {
                match protocol::read_message(&mut reader, &mut reasm) {
                    Ok(msg) => match msg.msg_type {
                        protocol::MSG_PING => {
                            let sent = {
                                let mut g = reader_writer.lock().unwrap_or_else(|e| e.into_inner());
                                let (w, seq) = &mut *g;
                                protocol::write_message(
                                    w,
                                    seq,
                                    protocol::MSG_PONG,
                                    msg.request_id,
                                    &[],
                                )
                                .is_ok()
                            };
                            let ev = if sent {
                                Inbound::Ping
                            } else {
                                Inbound::ReadFailed
                            };
                            if tx.send(ev).is_err() {
                                return;
                            }
                        }
                        protocol::MSG_PONG => {
                            if tx.send(Inbound::Pong(msg.request_id)).is_err() {
                                return;
                            }
                        }
                        protocol::MSG_SYNC_ACK => {
                            if tx.send(parse_ack(&msg)).is_err() {
                                return;
                            }
                        }
                        protocol::MSG_SYNC_STOP => {
                            let _ = tx.send(Inbound::SyncStop);
                            return;
                        }
                        _other => {
                            if tx.send(Inbound::Other).is_err() {
                                return;
                            }
                        }
                    },
                    Err(_) => {
                        let _ = tx.send(Inbound::ReadFailed);
                        return;
                    }
                }
            }
        });

        // Send our PINGs, then one multi-chunk SYNC_BATCH (20,000-byte body).
        for &id in &NET_PING_IDS {
            let mut g = writer.lock().unwrap_or_else(|e| e.into_inner());
            let (w, seq) = &mut *g;
            if protocol::write_message(w, seq, protocol::MSG_PING, id, &[]).is_err() {
                return fail(E_WRITE, "ipc ping write failed");
            }
        }
        let mut batch = 1u64.to_be_bytes().to_vec();
        batch.extend_from_slice(&200u16.to_be_bytes());
        batch.extend_from_slice(&probe_batch_body(BATCH_BODY_LEN));
        {
            let mut g = writer.lock().unwrap_or_else(|e| e.into_inner());
            let (w, seq) = &mut *g;
            if protocol::write_message(w, seq, protocol::MSG_SYNC_BATCH, 900, &batch).is_err() {
                return fail(E_WRITE, "ipc sync_batch write failed");
            }
        }

        let mut pings = 0u32;
        let mut pongs = 0u32;
        let mut ack_ok = false;
        let mut stop_seen = false;
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if pings == CORE_PING_COUNT && pongs == NET_PING_IDS.len() as u32 && ack_ok && stop_seen
            {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining) {
                Ok(Inbound::Ping) => pings += 1,
                Ok(Inbound::Pong(id)) if NET_PING_IDS.contains(&id) => pongs += 1,
                Ok(Inbound::SyncAck { batch_id, pos_ok }) if batch_id == 1 => ack_ok = pos_ok,
                Ok(Inbound::SyncStop) => stop_seen = true,
                Ok(Inbound::ReadFailed) => return fail(E_FRAME, "ipc reader failed"),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if pings != CORE_PING_COUNT || pongs != NET_PING_IDS.len() as u32 || !ack_ok || !stop_seen {
            return fail(
                E_FULLDUPLEX,
                &format!(
                    "full-duplex incomplete ping_recv={pings} pong_recv={pongs} ack_ok={ack_ok} stop_seen={stop_seen}"
                ),
            );
        }
        println!(
            "indigo-net: full_duplex true ping_recv={} pong_sent={} ping_sent={} pong_recv={} sync_batch_sent=1 sync_batch_bytes={} sync_batch_chunks={} sync_ack_recv={} sync_stop_recv={} concurrent_rw=true",
            pings,
            pings,
            NET_PING_IDS.len(),
            pongs,
            BATCH_BODY_LEN,
            (10 + BATCH_BODY_LEN).div_ceil(protocol::MAX_CHUNK_DATA),
            ack_ok,
            stop_seen,
        );
        println!("indigo-net: stage2_cp1=done exit=0");
        ExitCode::SUCCESS
    }

    fn parse_ack(msg: &Message) -> Inbound {
        if msg.body.len() < 10 {
            return Inbound::ReadFailed;
        }
        let batch_id = u64::from_be_bytes(msg.body[..8].try_into().unwrap_or([0; 8]));
        let pos_len = u16::from_be_bytes([msg.body[8], msg.body[9]]) as usize;
        if msg.body.len() != 10 + pos_len {
            return Inbound::ReadFailed;
        }
        let pos_ok = std::str::from_utf8(&msg.body[10..]).map_or(false, |s| s == ACK_POS);
        Inbound::SyncAck { batch_id, pos_ok }
    }

    fn read_bounded_line<R: Read>(r: &mut R, max: usize, out: &mut Vec<u8>) -> std::io::Result<()> {
        loop {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            out.push(b[0]);
            if b[0] == b'\n' {
                return Ok(());
            }
            if out.len() >= max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeds bound",
                ));
            }
        }
    }
}

#[cfg(all(
    not(feature = "stage1-proof"),
    not(feature = "cp1-proof"),
    not(feature = "cp3-proof")
))]
mod stage2_cp2_idle {
    //! Checkpoint 2 build: no network activity in Checkpoint 2. Only the
    //! egress-guard self-test runs; no socket is opened, no HTTP request is
    //! made, no IPC listener is started (Checkpoint 2 exercises the persistent
    //! store, guard and crash recovery in indigo-core only).
    use indigo_net::egress;
    use std::net::IpAddr;
    use std::process::ExitCode;

    pub fn main() -> ExitCode {
        let mut cases: Vec<&str> = vec![
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ];
        let standin_allowed = egress::standin_allowed();
        if !standin_allowed {
            cases.push("198.18.0.5");
            cases.push("198.19.255.254");
        }
        let mut blocked = 0usize;
        for s in &cases {
            match s.parse::<IpAddr>() {
                Ok(ip) if egress::is_blocked_ip(ip) => blocked += 1,
                _ => {
                    println!("indigo-net: result=fail exit=73 detail=egress guard self-test");
                    return ExitCode::from(73);
                }
            }
        }
        if egress::is_blocked_ip("1.1.1.1".parse().unwrap()) {
            println!("indigo-net: result=fail exit=73 detail=guard blocked public");
            return ExitCode::from(73);
        }
        println!(
            "indigo-net: cp2_idle egress_guard_selftest blocked={blocked} loopback=blocked private=blocked linklocal=blocked public_allowed=true standin_allowed={standin_allowed} network_requests=0"
        );
        println!("indigo-net: stage2_cp2_idle=done exit=0");
        ExitCode::SUCCESS
    }
}

#[cfg(all(
    feature = "cp3-proof",
    not(feature = "stage1-proof"),
    not(feature = "cp1-proof")
))]
mod stage2_cp3 {
    //! Stage 2 Checkpoint 3 net-worker: bounded HTTP_REQUEST proxy for the
    //! login + whoami (and device-key upload/query) endpoints used by
    //! indigo-core. The homeserver host comes from the compile-time pinned
    //! host, or (only with the `test-homeserver` feature) from
    //! `/etc/indigo/test-config.json`; `matrix.org` is never accepted. The
    //! egress guard, TLS 1.3-only and redirect refusal stay active; the
    //! bearer token/password exist only transiently in zeroizing buffers and
    //! are never logged. All copies (parsed request, request head, raw
    //! response, decoded body, response frame) are wiped on drop/error paths.
    use indigo_net::egress::{self, block_reason};
    use indigo_net::http::{self, HttpError, MAX_HTTP_RESPONSE};
    use indigo_net::{dns, policy, protocol, testcfg};
    use rustix::net::{accept_with, SocketFlags};
    use std::fs::{File, OpenOptions};
    use std::io::{BufReader, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use zeroize::{Zeroize, Zeroizing};

    const NAMESERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);
    const IPC_LISTEN: &str = "/dev/violet/ipc/listen/indigo-net";
    const MAX_IDENTITY_LINE: usize = 128;
    const DNS_TIMEOUT: Duration = Duration::from_secs(5);
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const TLS_TIMEOUT: Duration = Duration::from_secs(15);
    const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
    const MAX_RESPONSE_BODY: usize = protocol::MAX_HTTP_RESPONSE_BODY;

    const E_LISTEN: u8 = 70;
    const E_IDENTITY: u8 = 71;
    const E_FRAME: u8 = 72;
    const E_BLOCKED: u8 = 73;
    const E_DNS: u8 = 74;
    const E_CONNECT: u8 = 75;
    const E_TLS: u8 = 76;
    const E_HTTP: u8 = 77;
    const E_CONFIG: u8 = 78;
    const E_WRITE: u8 = 79;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ACCEPT_FLAGS: SocketFlags = SocketFlags::CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const ACCEPT_FLAGS: SocketFlags = SocketFlags::empty();

    fn fail(code: u8, detail: &str) -> ExitCode {
        println!("indigo-net: result=fail exit={code} detail={detail}");
        ExitCode::from(code)
    }

    struct FetchOk {
        status: u16,
        body: Zeroizing<Vec<u8>>,
    }

    fn read_bounded_line<R: Read>(r: &mut R, max: usize, out: &mut Vec<u8>) -> std::io::Result<()> {
        loop {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            out.push(b[0]);
            if b[0] == b'\n' {
                return Ok(());
            }
            if out.len() >= max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeds bound",
                ));
            }
        }
    }

    fn resolve_guarded(host: &str) -> Result<IpAddr, String> {
        egress::resolve_target(host, |h| {
            dns_query_all(NAMESERVER, h, Instant::now() + DNS_TIMEOUT)
        })
        .map_err(|e| match e {
            egress::ResolveError::InvalidHost => "dns invalid host".to_string(),
            egress::ResolveError::Dns(_) => "dns query failed".to_string(),
            egress::ResolveError::Blocked { reason, .. } => format!("egress blocked ({reason})"),
        })
    }

    fn fetch_https(
        host: &str,
        roots: &rustls::RootCertStore,
        method: &str,
        path: &str,
        auth_grant: Option<&[u8]>,
        body: &[u8],
    ) -> Result<FetchOk, (u8, String)> {
        let ip = resolve_guarded(host).map_err(|e| (E_DNS, e))?;
        if let Some(reason) = block_reason(ip) {
            return Err((E_BLOCKED, format!("egress blocked {reason}")));
        }
        let addr = SocketAddr::new(ip, 443);
        let mut tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .map_err(|e| (E_CONNECT, format!("connect error={e}")))?;
        let peer = tcp
            .peer_addr()
            .map_err(|e| (E_CONNECT, format!("peer_addr error={e}")))?;
        if peer.ip() != ip {
            return Err((E_CONNECT, "peer does not match pinned ip".to_string()));
        }
        if let Some(reason) = block_reason(peer.ip()) {
            return Err((E_BLOCKED, format!("egress blocked {reason}")));
        }
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| (E_TLS, format!("config: {e}")))?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|e| (E_TLS, format!("server name: {e}")))?;
        let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| (E_TLS, format!("connection: {e}")))?;
        let tls_deadline = Instant::now() + TLS_TIMEOUT;
        while conn.is_handshaking() {
            if Instant::now() >= tls_deadline {
                return Err((E_TLS, "handshake deadline exceeded".to_string()));
            }
            conn.complete_io(&mut tcp)
                .map_err(|e| (E_TLS, format!("handshake IO: {e}")))?;
        }
        let version = conn.protocol_version();
        if version != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err((E_TLS, format!("negotiated version={version:?}")));
        }
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let head = http::build_request_head(method, path, host, auth_grant, body.len())
            .map_err(|e| (E_HTTP, format!("request head: {e:?}")))?;
        tls.write_all(head.as_bytes())
            .and_then(|_| {
                if body.is_empty() {
                    Ok(())
                } else {
                    tls.write_all(body)
                }
            })
            .and_then(|_| tls.flush())
            .map_err(|e| (E_HTTP, format!("request write: {e}")))?;
        drop(head);
        let http_deadline = Instant::now() + HTTP_TIMEOUT;
        let _ = tls.sock.set_read_timeout(Some(HTTP_TIMEOUT));
        // Strict read+parse: TLS UnexpectedEof (missing close_notify) fails
        // closed for close-delimited responses and never accepts a partial
        // Content-Length/chunked body.
        let parsed = match http::read_and_parse_response(
            &mut tls,
            MAX_HTTP_RESPONSE,
            MAX_RESPONSE_BODY,
            http_deadline,
        ) {
            Ok(p) => p,
            Err(HttpError::Redirect { status, .. }) => {
                return Err((E_HTTP, format!("redirect refused status={status}")));
            }
            Err(e) => return Err((E_HTTP, format!("response: {}", e.as_str()))),
        };
        Ok(FetchOk {
            status: parsed.status,
            body: parsed.body,
        })
    }

    fn dns_query_type(
        server: Ipv4Addr,
        host: &str,
        qtype: u16,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, String> {
        let (id, q) = dns::build_random_query(host, qtype).map_err(|e| e.as_str().to_string())?;
        let resolver = SocketAddr::new(IpAddr::V4(server), 53);
        let sock =
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| "dns_bind".to_string())?;
        sock.send_to(&q, resolver)
            .map_err(|_| "dns_send".to_string())?;
        let mut buf = [0u8; dns::MAX_RESPONSE];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err("dns_deadline".to_string());
            }
            let _ = sock.set_read_timeout(Some(deadline - now));
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    match dns::parse_response_from(&buf[..n], from, resolver, id, &q) {
                        Ok(answers) => return Ok(answers),
                        Err(dns::DnsError::UnexpectedSource) => continue,
                        Err(e) => return Err(e.as_str().to_string()),
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err("dns_timeout".to_string());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("dns_recv".to_string()),
            }
        }
    }

    fn dns_query_all(
        server: Ipv4Addr,
        host: &str,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, String> {
        let mut out = dns_query_type(server, host, dns::TYPE_A, deadline)?;
        let v6 = dns_query_type(server, host, dns::TYPE_AAAA, deadline)?;
        out.extend(v6);
        if out.is_empty() {
            return Err("dns_no_answers".to_string());
        }
        Ok(out)
    }

    pub fn main() -> ExitCode {
        println!("indigo-net: stage2_cp3=start arch=aarch64 capability_net=present ipc_listen={IPC_LISTEN}");
        println!(
            "indigo-net: protocol_v3 max_frame_payload={} max_chunk_data={} version={}",
            protocol::MAX_FRAME_PAYLOAD,
            protocol::MAX_CHUNK_DATA,
            protocol::PROTOCOL_VERSION
        );

        // Egress guard self-test stays active in the CP3 build.
        let standin_allowed = egress::standin_allowed();
        let mut blocked_cases: Vec<&str> = vec![
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ];
        if !standin_allowed {
            blocked_cases.push("198.18.0.5");
            blocked_cases.push("198.19.255.254");
        }
        let mut blocked_count = 0usize;
        for s in &blocked_cases {
            match s.parse::<IpAddr>() {
                Ok(ip) if egress::is_blocked_ip(ip) => blocked_count += 1,
                _ => return fail(E_BLOCKED, "guard self-test missed a blocked case"),
            }
        }
        if egress::is_blocked_ip("1.1.1.1".parse().unwrap()) {
            return fail(E_BLOCKED, "guard self-test blocked a public address");
        }
        let standin_is_blocked = egress::is_blocked_ip("198.18.0.5".parse().unwrap());
        if standin_allowed == standin_is_blocked {
            return fail(E_BLOCKED, "stand-in policy mismatch");
        }
        println!(
            "indigo-net: egress_guard_selftest blocked={blocked_count} loopback=blocked private=blocked linklocal=blocked public_allowed=true standin_allowed={standin_allowed}"
        );
        #[cfg(feature = "e2e-proof")]
        {
            // E2E: planted loopback / link-local targets must be refused before
            // any connect attempt (no socket is opened for these).
            for target in ["127.0.0.1", "169.254.169.254"] {
                let ip: IpAddr = match target.parse() {
                    Ok(ip) => ip,
                    Err(_) => return fail(E_BLOCKED, "planted egress target parse"),
                };
                match block_reason(ip) {
                    Some(reason) => println!(
                        "indigo-net: egress_blocked target={target} resolved={ip} reason={reason} connect_attempted=false"
                    ),
                    None => return fail(E_BLOCKED, "egress guard allowed a planted target"),
                }
            }
        }

        // CP3 homeserver target: pinned host, or the test-config host under
        // the test-homeserver feature (matrix.org is always rejected).
        let cfg = match testcfg::homeserver_config() {
            Ok(c) => c,
            Err(e) => return fail(E_CONFIG, &format!("homeserver config: {e}")),
        };
        let roots = match testcfg::root_store(&cfg) {
            Ok(r) => r,
            Err(e) => return fail(E_CONFIG, &format!("root store: {e}")),
        };
        println!(
            "indigo-net: cp3_config homeserver_host={} host_is_matrix_org=false custom_ca={}",
            cfg.hostname,
            cfg.ca_cert.is_some()
        );

        let listener = match OpenOptions::new().read(true).write(true).open(IPC_LISTEN) {
            Ok(f) => f,
            Err(_) => return fail(E_LISTEN, "open ipc listener failed"),
        };
        println!("indigo-net: listening path={IPC_LISTEN} service=indigo-net");
        if let Ok(mut sys) = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/violet/sys")
        {
            let _ = sys.write_all(b"home\n");
        }
        let accepted = match accept_with(&listener, ACCEPT_FLAGS) {
            Ok(fd) => File::from(fd),
            Err(_) => return fail(E_LISTEN, "accept failed"),
        };
        let reader_file = match accepted.try_clone() {
            Ok(f) => f,
            Err(_) => return fail(E_LISTEN, "ipc dup (try_clone) failed"),
        };
        let mut reader = BufReader::new(reader_file);
        let mut ident = Vec::new();
        if read_bounded_line(&mut reader, MAX_IDENTITY_LINE, &mut ident).is_err() {
            return fail(E_IDENTITY, "identity line read failed");
        }
        let peer = match policy::check_peer_identity_line(&ident) {
            Ok(p) => p,
            Err(_) => return fail(E_IDENTITY, "peer rejected"),
        };
        println!("indigo-net: peer={peer} identity=ok");
        let mut writer = accepted;

        let mut reasm = protocol::Reassembler::new();
        let mut tx_seq = protocol::SendSeq::new();
        let mut served = 0u32;
        loop {
            let mut msg = match protocol::read_message(&mut reader, &mut reasm) {
                Ok(m) => m,
                Err(_) => break,
            };
            match msg.msg_type {
                protocol::MSG_HTTP_REQUEST => {
                    let mut parsed = match http::parse_request_body(&msg.body) {
                        Ok(p) => p,
                        Err(e) => {
                            msg.body.zeroize();
                            return fail(E_FRAME, e);
                        }
                    };
                    msg.body.zeroize();
                    let allowed = policy::is_allowed_cp3_path(parsed.method, &parsed.path)
                        || ((cfg!(feature = "cp4-proof") || cfg!(feature = "e2e-proof"))
                            && policy::is_allowed_cp4_sync_target(parsed.method, &parsed.path))
                        || (cfg!(feature = "e2e-proof")
                            && cfg.room_id.as_deref().is_some_and(|room| {
                                policy::is_allowed_e2e_send_target(
                                    parsed.method,
                                    &parsed.path,
                                    room,
                                )
                            }));
                    if !allowed {
                        return fail(E_FRAME, "cp3/cp4 path allow-list rejected");
                    }
                    let method_str = match parsed.method {
                        protocol::METHOD_GET => "GET",
                        protocol::METHOD_POST => "POST",
                        protocol::METHOD_PUT => "PUT",
                        _ => return fail(E_FRAME, "HTTP_REQUEST method"),
                    };
                    let auth_opt: Option<&[u8]> = if parsed.auth.is_empty() {
                        None
                    } else {
                        Some(parsed.auth.as_slice())
                    };
                    match fetch_https(
                        &cfg.hostname,
                        &roots,
                        method_str,
                        &parsed.path,
                        auth_opt,
                        &parsed.payload,
                    ) {
                        Ok(mut ok) => {
                            let status = ok.status;
                            let body_bytes = ok.body.len();
                            let mut out = Zeroizing::new(Vec::with_capacity(2 + ok.body.len()));
                            out.extend_from_slice(&status.to_be_bytes());
                            out.extend_from_slice(ok.body.as_slice());
                            let wrote = protocol::write_message(
                                &mut writer,
                                &mut tx_seq,
                                protocol::MSG_HTTP_RESPONSE,
                                msg.request_id,
                                out.as_slice(),
                            );
                            out.zeroize();
                            ok.body.zeroize();
                            // Room-send paths carry the throwaway room id and
                            // txn id; log the shape only, never those ids.
                            let logged_path = if parsed.path.contains("/send/") {
                                "/_matrix/client/v3/rooms/<redacted>/send/m.room.encrypted/<redacted>"
                                    .to_string()
                            } else {
                                parsed.path.clone()
                            };
                            parsed.auth.zeroize();
                            parsed.payload.zeroize();
                            if wrote.is_err() {
                                return fail(E_WRITE, "ipc http response write failed");
                            }
                            served += 1;
                            println!(
                                "indigo-net: http_request id={} method={} path={} status={} body_bytes={} tls=TLSv1.3",
                                msg.request_id, method_str, logged_path, status, body_bytes
                            );
                        }
                        Err((code, detail)) => {
                            // `parsed` (Zeroizing auth/payload) drops and wipes
                            // on this early return.
                            println!(
                                "indigo-net: http_request_failed path={} code={} detail={}",
                                parsed.path, code, detail
                            );
                            return fail(code, &detail);
                        }
                    }
                }
                protocol::MSG_SYNC_STOP => {
                    println!("indigo-net: ipc_stop served={served}");
                    break;
                }
                protocol::MSG_PING => {
                    let _ = protocol::write_message(
                        &mut writer,
                        &mut tx_seq,
                        protocol::MSG_PONG,
                        msg.request_id,
                        &[],
                    );
                }
                _ => return fail(E_FRAME, "unexpected message type"),
            }
        }
        println!("indigo-net: stage2_cp3=done exit=0");
        ExitCode::SUCCESS
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(feature = "stage1-proof")]
    {
        return stage1::main();
    }
    #[cfg(all(feature = "cp1-proof", not(feature = "stage1-proof")))]
    {
        return stage2_cp1::main();
    }
    #[cfg(all(
        feature = "cp3-proof",
        not(feature = "stage1-proof"),
        not(feature = "cp1-proof")
    ))]
    {
        return stage2_cp3::main();
    }
    #[cfg(all(
        not(feature = "stage1-proof"),
        not(feature = "cp1-proof"),
        not(feature = "cp3-proof")
    ))]
    {
        stage2_cp2_idle::main()
    }
}

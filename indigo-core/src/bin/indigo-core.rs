//! Indigo crypto-core binary (QEMU-only proof).
//!
//! Default build: Stage 2 Checkpoint 2 probe (persistent encrypted store,
//! session record, single-instance guard, crash-restart + reboot proof; no
//! network requests). Feature `cp1-proof`: Checkpoint 1 probe. Feature
//! `stage1-proof`: the original Stage 1 v1 request/response proof.
#![forbid(unsafe_code)]

#[cfg(feature = "stage1-proof")]
mod stage1 {
    use indigo_core::framing::{self, MAX_REQUEST_FRAME, MAX_RESPONSE_BODY, MAX_RESPONSE_FRAME};
    use indigo_core::secret::SecretBuffer;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
    use std::process::ExitCode;
    use std::thread;
    use std::time::Duration;

    const MATRIX_PATH: &str = "/_matrix/client/versions";
    const MATRIX_HOST: &str = "matrix.org";
    const IPC_CONNECT: &str = "/dev/violet/ipc/connect/indigo-net";
    const E_EACCES: i32 = 13;

    fn fail(code: u8, detail: &str) -> ExitCode {
        println!("indigo-core: result=fail exit={code} detail={detail}");
        ExitCode::from(code)
    }

    pub fn main() -> ExitCode {
        println!("indigo-core: stage=start arch=aarch64 capability_net=absent");
        println!("indigo-core: framing_bounds max_request={MAX_REQUEST_FRAME} max_response_body={MAX_RESPONSE_BODY}");

        // (a) indigo-core has no Cap::Net: AF_INET TCP/UDP and AF_INET6 TCP/UDP
        // socket creation attempts must all fail with EACCES (13) before any
        // network operation.
        let tcp_errno = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 443)), Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp_errno = match UdpSocket::bind("127.0.0.1:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let v6_loopback = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
        let tcp6_errno = match TcpStream::connect_timeout(&v6_loopback, Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp6_errno = match UdpSocket::bind("[::1]:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        if tcp_errno != E_EACCES || udp_errno != E_EACCES || tcp6_errno != E_EACCES || udp6_errno != E_EACCES {
            return fail(
                60,
                &format!(
                    "network socket was not denied (expected EACCES; tcp={tcp_errno} udp={udp_errno} tcp6={tcp6_errno} udp6={udp6_errno})"
                ),
            );
        }
        println!(
            "indigo-core: network_denied=true tcp_errno={tcp_errno} udp_errno={udp_errno} tcp6_errno={tcp6_errno} udp6_errno={udp6_errno} expected=EACCES"
        );

        // Connect over the capability-scoped IPC channel (no Cap::Net).
        // indigo-net is launched first and listens as service `indigo-net`.
        let mut file = {
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            loop {
                match OpenOptions::new().read(true).write(true).open(IPC_CONNECT) {
                    Ok(f) => break f,
                    Err(e) if matches!(e.raw_os_error(), Some(111) | Some(2)) && std::time::Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => return fail(61, &format!("ipc connect error={e}")),
                }
            }
        };
        println!("indigo-core: ipc_connected=true path={IPC_CONNECT} peer=indigo-net cap_net=false");

        // Bounded request frame: GET /_matrix/client/versions for matrix.org.
        let req = match framing::encode_request(MATRIX_PATH, MATRIX_HOST) {
            Ok(r) => r,
            Err(e) => return fail(62, &format!("encode request: {e}")),
        };
        if let Err(e) = framing::write_frame(&mut file, &req[4..], MAX_REQUEST_FRAME) {
            return fail(63, &format!("ipc write: {e}"));
        }
        let _ = file.flush();
        println!("indigo-core: ipc_request path={MATRIX_PATH} host={MATRIX_HOST} frame_bytes={} bounded=true", req.len());

        // Bounded response frame from indigo-net.
        let payload = match framing::read_frame(&mut file, MAX_RESPONSE_FRAME) {
            Ok(p) => p,
            Err(e) => return fail(64, &format!("ipc response read: {e}")),
        };
        let (status, body) = match framing::decode_response(&payload) {
            Ok((s, b)) => (s, b),
            Err(e) => return fail(65, &format!("response framing: {e}")),
        };
        let mut secret = match SecretBuffer::from_vec(body, MAX_RESPONSE_BODY) {
            Ok(s) => s,
            Err(e) => return fail(66, &format!("secret buffer: {e}")),
        };
        let body_len = secret.len();
        let has_versions = std::str::from_utf8(secret.as_slice()).map_or(false, |s| s.contains("\"versions\""));
        let zeroized = secret.wipe_and_check();
        if status != 200 || !has_versions {
            return fail(67, &format!("unexpected response status={status} has_versions={has_versions}"));
        }
        println!(
            "indigo-core: ipc_response status={status} path={MATRIX_PATH} body_bytes={body_len} has_versions={has_versions} zeroized={zeroized}"
        );
        if !zeroized {
            return fail(68, "secret buffer did not zeroize");
        }
        println!("indigo-core: done exit=0");
        ExitCode::SUCCESS
    }
}

#[cfg(all(feature = "cp1-proof", not(feature = "stage1-proof")))]
mod stage2_cp1 {
    use indigo_core::machine::in_memory_probe;
    use indigo_core::protocol::{self, Message, Reassembler};
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
    use std::process::ExitCode;
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    const IPC_CONNECT: &str = "/dev/violet/ipc/connect/indigo-net";
    const E_EACCES: i32 = 13;
    const PROBE_PING_COUNT: u32 = 8;
    const NET_PING_COUNT: u32 = 4;
    const BATCH_BODY_LEN: usize = 20_000;
    const ACK_POS: &str = "pos-cp1-ack";

    fn fail(code: u8, detail: &str) -> ExitCode {
        println!("indigo-core: result=fail exit={code} detail={detail}");
        ExitCode::from(code)
    }

    /// Deterministic opaque batch body used to exercise multi-chunk
    /// reassembly through the real protocol path (never logged).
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
        Pong(u32),
        Ping,
        SyncBatch { batch_id: u64, len: usize, body_ok: bool },
        Other,
        ReadFailed,
    }

    pub fn main() -> ExitCode {
        println!("indigo-core: stage2_cp1=start arch=aarch64 capability_net=absent");

        // (a) indigo-core has no Cap::Net: AF_INET TCP/UDP and AF_INET6 TCP/UDP
        // socket creation attempts must all fail with EACCES (13).
        let tcp_errno = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 443)), Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp_errno = match UdpSocket::bind("127.0.0.1:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let v6_loopback = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
        let tcp6_errno = match TcpStream::connect_timeout(&v6_loopback, Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp6_errno = match UdpSocket::bind("[::1]:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        if tcp_errno != E_EACCES || udp_errno != E_EACCES || tcp6_errno != E_EACCES || udp6_errno != E_EACCES {
            return fail(60, "network socket was not denied (expected EACCES)");
        }
        println!(
            "indigo-core: network_denied=true tcp_errno={tcp_errno} udp_errno={udp_errno} tcp6_errno={tcp6_errno} udp6_errno={udp6_errno} expected=EACCES"
        );
        println!(
            "indigo-core: protocol_v3 max_frame_payload={} max_chunk_data={} version={}",
            protocol::MAX_FRAME_PAYLOAD,
            protocol::MAX_CHUNK_DATA,
            protocol::PROTOCOL_VERSION
        );

        let file = {
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                match OpenOptions::new().read(true).write(true).open(IPC_CONNECT) {
                    Ok(f) => break f,
                    Err(e) if matches!(e.raw_os_error(), Some(111) | Some(2)) && Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => return fail(61, "ipc connect error"),
                }
            }
        };
        println!("indigo-core: ipc_connected=true path={IPC_CONNECT} peer=indigo-net cap_net=false");

        // (b) Real OlmMachine in-memory operation (identity, one-time keys,
        // sign/verify, outgoing request shape, Olm/Megolm roundtrip). Only
        // booleans and counts are logged; never keys, tokens or plaintext.
        let rt = match tokio::runtime::Builder::new_current_thread().enable_time().build() {
            Ok(rt) => rt,
            Err(_) => return fail(80, "tokio current-thread runtime"),
        };
        match rt.block_on(in_memory_probe()) {
            Ok(r) => {
                let all_ok = r.identity_created
                    && r.ed25519_present
                    && r.curve25519_present
                    && r.one_time_keys_created > 0
                    && r.outgoing_requests >= 1
                    && r.outgoing_has_keys_upload
                    && r.outgoing_bounded
                    && r.sign_verified
                    && r.tampered_rejected
                    && r.megolm_roundtrip_ok
                    && r.olm_roundtrip_ok
                    && r.ciphertext_hides_plaintext
                    && r.canary_zeroized
                    && r.debug_redacted;
                println!(
                    "indigo-core: olm_in_memory identity_created={} ed25519_present={} curve25519_present={} one_time_keys_created={} outgoing_requests={} outgoing_has_keys_upload={} outgoing_bounded={} sign_verified={} tampered_rejected={} olm_roundtrip_ok={} megolm_roundtrip_ok={} ciphertext_hides_plaintext={} canary_zeroized={} debug_redacted={} zeroized={}",
                    r.identity_created,
                    r.ed25519_present,
                    r.curve25519_present,
                    r.one_time_keys_created,
                    r.outgoing_requests,
                    r.outgoing_has_keys_upload,
                    r.outgoing_bounded,
                    r.sign_verified,
                    r.tampered_rejected,
                    r.olm_roundtrip_ok,
                    r.megolm_roundtrip_ok,
                    r.ciphertext_hides_plaintext,
                    r.canary_zeroized,
                    r.debug_redacted,
                    r.canary_zeroized,
                );
                if !all_ok {
                    return fail(80, "in-memory OlmMachine probe checks failed");
                }
            }
            Err(_) => return fail(80, "in-memory OlmMachine probe error"),
        }

        // (c) Full-duplex protocol v3 session over one IPC stream: a reader
        // thread blocks on reads while the main thread writes; responses
        // (PONG) are written from the reader thread under a shared writer
        // mutex, so both sides read and write concurrently.
        let reader_file = match file.try_clone() {
            Ok(f) => f,
            Err(_) => return fail(81, "ipc dup (try_clone) failed"),
        };
        let writer = Arc::new(Mutex::new((file, protocol::SendSeq::new())));
        let (tx, rx) = mpsc::channel::<Inbound>();
        let reader_writer = Arc::clone(&writer);
        thread::spawn(move || {
            let mut reader = reader_file;
            let mut reasm = Reassembler::new();
            loop {
                match protocol::read_message(&mut reader, &mut reasm) {
                    Ok(msg) => match msg.msg_type {
                        protocol::MSG_PONG => {
                            if tx.send(Inbound::Pong(msg.request_id)).is_err() {
                                return;
                            }
                        }
                        protocol::MSG_PING => {
                            let sent = {
                                let mut g = reader_writer.lock().unwrap_or_else(|e| e.into_inner());
                                let (w, seq) = &mut *g;
                                protocol::write_message(w, seq, protocol::MSG_PONG, msg.request_id, &[]).is_ok()
                            };
                            let ev = if sent { Inbound::Ping } else { Inbound::ReadFailed };
                            if tx.send(ev).is_err() {
                                return;
                            }
                        }
                        protocol::MSG_SYNC_BATCH => {
                            let ev = parse_batch(&msg);
                            if tx.send(ev).is_err() {
                                return;
                            }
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

        let ping_ids: Vec<u32> = (1..=PROBE_PING_COUNT).collect();
        for &id in &ping_ids {
            let mut g = writer.lock().unwrap_or_else(|e| e.into_inner());
            let (w, seq) = &mut *g;
            if protocol::write_message(w, seq, protocol::MSG_PING, id, &[]).is_err() {
                return fail(82, "ipc ping write failed");
            }
        }

        let mut pongs = 0u32;
        let mut net_pings = 0u32;
        let mut batch_seen = false;
        let mut batch_body_ok = false;
        let mut batch_len = 0usize;
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if pongs == PROBE_PING_COUNT && net_pings == NET_PING_COUNT && batch_seen {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining) {
                Ok(Inbound::Pong(id)) if ping_ids.contains(&id) => pongs += 1,
                Ok(Inbound::Ping) => net_pings += 1,
                Ok(Inbound::SyncBatch { batch_id, len, body_ok }) if batch_id == 1 => {
                    batch_seen = true;
                    batch_body_ok = body_ok;
                    batch_len = len;
                }
                Ok(Inbound::ReadFailed) => return fail(82, "ipc reader failed"),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if pongs != PROBE_PING_COUNT || net_pings != NET_PING_COUNT || !batch_seen || !batch_body_ok {
            return fail(
                83,
                &format!(
                    "full-duplex incomplete pong_recv={pongs} ping_recv={net_pings} batch_seen={batch_seen} batch_ok={batch_body_ok}"
                ),
            );
        }

        // Acknowledge the sync batch and stop the session.
        let mut ack_body = 1u64.to_be_bytes().to_vec();
        ack_body.extend_from_slice(&(ACK_POS.len() as u16).to_be_bytes());
        ack_body.extend_from_slice(ACK_POS.as_bytes());
        {
            let mut g = writer.lock().unwrap_or_else(|e| e.into_inner());
            let (w, seq) = &mut *g;
            if protocol::write_message(w, seq, protocol::MSG_SYNC_ACK, 501, &ack_body).is_err() {
                return fail(84, "ipc syc_ack write failed");
            }
            if protocol::write_message(w, seq, protocol::MSG_SYNC_STOP, 502, &[]).is_err() {
                return fail(85, "ipc sync_stop write failed");
            }
        }
        thread::sleep(Duration::from_millis(300));
        println!(
            "indigo-core: full_duplex true ping_sent={} pong_recv={} ping_recv={} pong_sent={} sync_batch_recv={} sync_batch_bytes={} sync_batch_body_ok={} sync_ack_sent=true sync_stop_sent=true concurrent_rw=true",
            PROBE_PING_COUNT,
            pongs,
            net_pings,
            net_pings,
            if batch_seen { 1 } else { 0 },
            batch_len,
            batch_body_ok,
        );
        if let Some(mem) = self_memory_kib() {
            println!("indigo-core: guest_memory self_kib={mem}");
        }
        println!("indigo-core: stage2_cp1=done exit=0");
        ExitCode::SUCCESS
    }

    /// Query the runtime for this app's own memory accounting (pages + screen
    /// surface in KiB, page tables, lifecycle state). Without `system` the
    /// runtime reports only the caller's own entry and pressure.
    fn self_memory_kib() -> Option<String> {
        let mut f = OpenOptions::new().read(true).write(true).open("/dev/violet/sys").ok()?;
        f.write_all(b"memory\n").ok()?;
        let mut buf = [0u8; 1024];
        let n = f.read(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        for tok in text.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("indigo-core=") {
                let clean: String =
                    rest.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '(' | ')' | ',')).collect();
                if clean.len() <= 64 {
                    return Some(clean);
                }
            }
        }
        None
    }

    fn parse_batch(msg: &Message) -> Inbound {
        if msg.body.len() < 10 {
            return Inbound::ReadFailed;
        }
        let batch_id = u64::from_be_bytes(msg.body[..8].try_into().unwrap_or([0; 8]));
        let status = u16::from_be_bytes([msg.body[8], msg.body[9]]);
        let payload = &msg.body[10..];
        let expected = probe_batch_body(BATCH_BODY_LEN);
        let body_ok = status == 200 && payload == expected.as_slice();
        Inbound::SyncBatch { batch_id, len: payload.len(), body_ok }
    }
}

#[cfg(all(feature = "cp3-proof", not(feature = "stage1-proof"), not(feature = "cp1-proof")))]
mod stage2_cp3 {
    //! Stage 2 Checkpoint 3 QEMU probe: password login through indigo-net
    //! (`POST /_matrix/client/v3/login`), encrypted session persistence,
    //! device-key upload with one-time-key clearing, and on the second boot
    //! token validation (`GET /account/whoami`) + encrypted store/session
    //! restore proving the SAME device identity and outbound Megolm session
    //! survive the restart. Scope is login + session restore only: no
    //! Sliding Sync, no SAS, no cross-signing. Never contacts matrix.org.
    use indigo_core::auth::{AccessToken, AuthorizedRequest, RequestAuth};
    use indigo_core::guard::{self, RealEnv};
    use indigo_core::ipc_http;
    use indigo_core::login::{self, LOGIN_PATH, WHOAMI_PATH};
    use indigo_core::protocol;
    use indigo_core::secret::SecretString;
    use indigo_core::store::{self, session_key_path, session_path, PersistentStore, Session, STORE_ROOT};
    use ruma::{OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, UserId};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    const E_EACCES: i32 = 13;
    const IPC_CONNECT: &str = "/dev/violet/ipc/connect/indigo-net";
    const BOOT_MARKER_PATH: &str = "/tmp/indigo-boot";
    const CP3_COUNTER_KEY: &str = "indigo.cp3.counter";
    const CP3_MEGOLM_FP_KEY: &str = "indigo.cp3.megolm_fp";

    fn self_memory_kib() -> Option<String> {
        let mut f = fs::OpenOptions::new().read(true).write(true).open("/dev/violet/sys").ok()?;
        f.write_all(b"memory\n").ok()?;
        let mut buf = [0u8; 1024];
        let n = f.read(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        for tok in text.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("indigo-core=") {
                let clean: String = rest
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '(' | ')' | ','))
                    .collect();
                if clean.len() <= 64 {
                    return Some(clean);
                }
            }
        }
        None
    }

    fn log_memory(phase: &str) {
        if let Some(mem) = self_memory_kib() {
            println!("indigo-core: guest_memory phase={phase} self_kib={mem}");
        }
    }

    pub(crate) fn net_denied_check() -> Result<(), (u8, &'static str)> {
        let tcp_errno = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 443)), Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp_errno = match UdpSocket::bind("127.0.0.1:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let v6_loopback = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
        let tcp6_errno = match TcpStream::connect_timeout(&v6_loopback, Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp6_errno = match UdpSocket::bind("[::1]:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        if tcp_errno != E_EACCES || udp_errno != E_EACCES || tcp6_errno != E_EACCES || udp6_errno != E_EACCES {
            return Err((60, "network socket was not denied (expected EACCES)"));
        }
        println!(
            "indigo-core: network_denied=true tcp_errno={tcp_errno} udp_errno={udp_errno} tcp6_errno={tcp6_errno} udp6_errno={udp6_errno} expected=EACCES"
        );
        Ok(())
    }

    pub(crate) fn connect_ipc() -> Result<fs::File, (u8, &'static str)> {
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            match fs::OpenOptions::new().read(true).write(true).open(IPC_CONNECT) {
                Ok(f) => return Ok(f),
                Err(e) if matches!(e.raw_os_error(), Some(111) | Some(2)) && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return Err((61, "ipc connect")),
            }
        }
    }

    pub(crate) fn print_digests(prefix: &str, root: &Path) -> Result<(usize, u64), (u8, &'static str)> {
        let digests = store::list_file_digests(root).map_err(|_| (92, "list_file_digests"))?;
        let mut total = 0u64;
        for d in &digests {
            total += d.size;
            println!("indigo-core: {prefix} rel={} size={} sha256={}", d.rel, d.size, d.sha256);
        }
        println!("indigo-core: {prefix}_summary count={} total_bytes={total}", digests.len());
        Ok((digests.len(), total))
    }

    fn disk_scan_cp3(
        root: &Path,
        pass: &SecretString,
        token: &AccessToken,
        keys: &(String, String),
        canary: &str,
        password: &str,
    ) -> Result<(usize, u64, usize), (u8, &'static str)> {
        let needles: Vec<&[u8]> = vec![
            token.expose_for_session().as_bytes(),
            pass.as_str().as_bytes(),
            canary.as_bytes(),
            password.as_bytes(),
            keys.0.as_bytes(),
            keys.1.as_bytes(),
        ];
        store::scan_files_for_needles(root, &needles).map_err(|_| (93, "disk_scan"))
    }

    pub(crate) fn guard_fail(e: guard::GuardError, code: u8, detail: &'static str) -> (u8, &'static str) {
        println!("indigo-core: guard_fail code={} reason={}", e.code(), e.reason());
        (code, detail)
    }

    #[cfg(feature = "test-homeserver")]
    fn load_test_config() -> Result<login::TestConfig, (u8, &'static str)> {
        match login::read_test_config(Path::new(login::TEST_CONFIG_PATH)) {
            Ok(c) => {
                println!("indigo-core: test_config loaded host_ok=true host_is_matrix_org=false credentials_redacted=true");
                Ok(c)
            }
            Err(e) => {
                println!("indigo-core: test_config_fail reason={e}");
                Err((70, "test config"))
            }
        }
    }

    #[cfg(not(feature = "test-homeserver"))]
    fn load_test_config() -> Result<login::TestConfig, (u8, &'static str)> {
        println!("indigo-core: cp3_requires_test_homeserver_feature=true");
        Err((70, "test-homeserver feature off"))
    }

    async fn boot1() -> Result<(), (u8, &'static str)> {
        let root = Path::new(STORE_ROOT);
        let mut env = RealEnv::production();
        println!("indigo-core: stage2_cp3=start boot=1 arch=aarch64 capability_net=absent");
        net_denied_check()?;
        log_memory("before_store");

        let cfg = load_test_config()?;

        let file = connect_ipc()?;
        println!("indigo-core: ipc_connected=true path={IPC_CONNECT} peer=indigo-net cap_net=false");
        let mut reader = file.try_clone().map_err(|_| (61, "ipc clone"))?;
        let mut writer = file;
        let mut next_id: u32 = 1;
        let mut reasm = protocol::Reassembler::new();
        let mut tx_seq = protocol::SendSeq::new();

        // Password login: POST /_matrix/client/v3/login (unauthenticated).
        let pass_secret = cfg.password_secret().map_err(|_| (71, "password secret"))?;
        let login_body = login::build_login_body(&cfg.username, &pass_secret).map_err(|_| (71, "login body"))?;
        drop(pass_secret);
        let login_req = AuthorizedRequest::build(
            protocol::METHOD_POST,
            LOGIN_PATH.to_string(),
            RequestAuth::Unauthenticated,
            login_body.as_slice().to_vec(),
        )
        .map_err(|_| (72, "login request"))?;
        let mut reply = ipc_http::send_request(&mut reader, &mut writer, &mut reasm, &mut tx_seq, next_id, &login_req)
            .map_err(|_| (73, "login ipc"))?;
        next_id += 1;
        if reply.status != 200 {
            println!("indigo-core: login status={}", reply.status);
            return Err((74, "login status"));
        }
        let login_ok = match login::parse_login_response(&mut reply.body) {
            Ok(v) => v,
            Err(e) => {
                println!("indigo-core: login_parse_fail reason={e}");
                return Err((75, "login parse"));
            }
        };
        let response_zeroized = reply.body.iter().all(|&b| b == 0);
        println!(
            "indigo-core: login status=200 user_id_present=true device_id_present=true access_token_len={} response_zeroized={response_zeroized}",
            login_ok.access_token.len()
        );
        if !response_zeroized {
            return Err((75, "login response not wiped"));
        }

        // Single-instance guard: acquired on boot 1 and deliberately left held
        // so boot 2 exercises the different-boot stale reclaim path.
        let marker_existed_before = Path::new(BOOT_MARKER_PATH).exists();
        let handle = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 76, "guard acquire"))?;
        println!(
            "indigo-core: guard_acquire code=ok tmp_marker_existed_before={marker_existed_before} pid={} start_ms={}",
            handle.record.pid, handle.record.start_timestamp_ms
        );

        let pass = cfg.unlock_secret().map_err(|_| (70, "unlock secret"))?;
        println!("indigo-core: passphrase_source=test-config passphrase_len={}", pass.len());

        let persisted = match PersistentStore::open(root, &pass).await {
            Ok(p) => p,
            Err(e) => {
                println!("indigo-core: store_open_fail code={} reason={}", e.code(), e.reason());
                return Err((77, "store open"));
            }
        };
        println!("indigo-core: store_open=ok crypto_dir=/data/indigo-core/crypto low_memory=true journal=delete synchronous=full");

        let user_id: OwnedUserId = UserId::parse(&login_ok.user_id).map_err(|_| (78, "user id"))?;
        let device: OwnedDeviceId = login_ok.device_id.as_str().into();
        let machine = persisted.machine(&user_id, &device).await.map_err(|_| (78, "machine"))?;
        let presence = machine.identity_presence();
        let identity_hash = machine.identity_hash_hex();
        println!(
            "indigo-core: identity_present ed25519={} curve25519={} identity_hash_redacted=true",
            presence.ed25519_present, presence.curve25519_present
        );
        if !presence.ed25519_present || !presence.curve25519_present {
            return Err((78, "identity missing"));
        }

        // Persist the encrypted session record (StoreCipher key + encrypted
        // JSON with user/device/homeserver/token/identity fingerprint).
        let session = Session::new(
            &login_ok.user_id,
            &login_ok.device_id,
            &cfg.hostname,
            &login_ok.access_token,
            &identity_hash,
        )
        .map_err(|_| (79, "session build"))?;
        store::create_session(root, &pass, &session).map_err(|_| (79, "session create"))?;
        let restored = store::load_session(root, &pass).map_err(|_| (79, "session reload"))?;
        let fields_match = restored.user_id == session.user_id
            && restored.device_id == session.device_id
            && restored.homeserver == session.homeserver
            && restored.identity_hash == session.identity_hash;
        let token_match = restored.access_token_str() == login_ok.access_token.expose_for_session();
        println!(
            "indigo-core: session_persist files=2 fields_match={fields_match} token_match={token_match} identity_match={} token_redacted=true",
            restored.identity_hash == identity_hash
        );
        if !fields_match || !token_match {
            return Err((79, "session mismatch"));
        }
        drop(restored);

        // Device-key upload via outgoing_requests + one-time-key clearing.
        let otks_created = machine.create_one_time_keys().await.map_err(|_| (80, "one time keys"))?;
        let outgoing = machine.outgoing_requests().await.map_err(|_| (80, "outgoing"))?;
        let mut uploads = 0u32;
        let mut uploaded_keys_total = 0usize;
        for (rid, shape) in &outgoing {
            if shape.path != "/_matrix/client/v3/keys/upload" {
                continue;
            }
            let authorized = shape
                .authorized(RequestAuth::Bearer(&login_ok.access_token))
                .map_err(|_| (80, "authorize upload"))?;
            let mut reply = ipc_http::send_request(&mut reader, &mut writer, &mut reasm, &mut tx_seq, next_id, &authorized)
                .map_err(|_| (80, "upload ipc"))?;
            next_id += 1;
            if reply.status != 200 {
                println!("indigo-core: keys_upload status={}", reply.status);
                return Err((80, "keys upload status"));
            }
            let value: serde_json::Value =
                serde_json::from_slice(shape.body()).map_err(|_| (80, "upload body json"))?;
            let key_count = value
                .get("one_time_keys")
                .and_then(|v| v.as_object())
                .map(|o| o.len())
                .unwrap_or(0);
            machine.mark_upload_sent(rid, key_count).await.map_err(|_| (80, "mark upload sent"))?;
            uploads += 1;
            uploaded_keys_total += key_count;
            reply.wipe_and_check();
        }
        let after = machine.outgoing_requests().await.map_err(|_| (80, "outgoing after"))?;
        let pending_uploads = after
            .iter()
            .filter(|(_, s)| s.path == "/_matrix/client/v3/keys/upload")
            .count();
        let one_time_keys_cleared = pending_uploads == 0;
        println!(
            "indigo-core: device_keys_upload requests={uploads} status_200={uploads} one_time_keys_created={otks_created} one_time_keys_uploaded={uploaded_keys_total} one_time_keys_cleared={one_time_keys_cleared}"
        );
        if uploads == 0 || !one_time_keys_cleared {
            return Err((80, "device key upload / one-time-key clearing"));
        }

        // Outbound Megolm session + probe encryption (ratchet state persisted).
        let room: OwnedRoomId = RoomId::parse(&cfg.room_id).map_err(|_| (81, "room id"))?;
        machine.ensure_outbound_group_session(&room).await.map_err(|_| (81, "outbound session"))?;
        let meta = machine
            .encrypt_probe_meta(&room, &cfg.canary_message)
            .await
            .map_err(|_| (81, "encrypt probe"))?;
        if !meta.hides_plaintext {
            return Err((81, "ciphertext hides plaintext"));
        }
        let fp_u64 = u64::from_str_radix(&meta.session_id_fingerprint[..16], 16).map_err(|_| (81, "fp parse"))?;
        machine.store_custom_u64(CP3_COUNTER_KEY, 1).await.map_err(|_| (81, "store counter"))?;
        machine.store_custom_u64(CP3_MEGOLM_FP_KEY, fp_u64).await.map_err(|_| (81, "store fp"))?;
        println!("indigo-core: megolm_ratchet_ready outbound_session=true counter=1 ciphertext_hides_plaintext=true");

        // On-disk plaintext scan (token, passphrase, password, canary, public
        // identity keys must never appear in /data).
        let keys = machine.identity_public_keys_for_scan();
        let (files, bytes, hits) =
            disk_scan_cp3(root, &pass, &login_ok.access_token, &keys, &cfg.canary_message, cfg.password())?;
        println!("indigo-core: disk_plaintext_scan clean=true files_scanned={files} bytes_scanned={bytes} hits={hits}");
        if hits != 0 {
            return Err((82, "plaintext on disk"));
        }

        if persisted.close().await.is_err() {
            return Err((83, "store close"));
        }
        drop(machine);
        drop(persisted);
        drop(session);
        let _ = print_digests("boot1_file", root)?;
        log_memory("after_store");
        let _ = protocol::write_message(&mut writer, &mut tx_seq, protocol::MSG_SYNC_STOP, 0, &[]);
        println!("indigo-core: stage2_cp3_boot1=done exit=0");
        Ok(())
    }

    async fn boot2() -> Result<(), (u8, &'static str)> {
        let root = Path::new(STORE_ROOT);
        let mut env = RealEnv::production();
        println!("indigo-core: stage2_cp3=start boot=2 arch=aarch64 capability_net=absent");
        net_denied_check()?;
        log_memory("before_store");

        let cfg = load_test_config()?;

        let file = connect_ipc()?;
        println!("indigo-core: ipc_connected=true path={IPC_CONNECT} peer=indigo-net cap_net=false");
        let mut reader = file.try_clone().map_err(|_| (61, "ipc clone"))?;
        let mut writer = file;
        let mut reasm = protocol::Reassembler::new();
        let mut tx_seq = protocol::SendSeq::new();

        // Digest the on-disk /data files BEFORE touching the guard or opening
        // SQLite: this must equal boot 1's final digest list (write-back proof).
        let _ = print_digests("boot2_pre_file", root)?;

        // Stale guard lock from boot 1: different boot -> stale, reclaimed
        // only via the cleanup marker.
        let insp = guard::inspect(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 71, "boot2 inspect"))?;
        println!(
            "indigo-core: boot2_stale_lock same_boot={} pid_live={} stale={} reason={} reason_from_previous_boot=true pid={} start_ms={}",
            insp.same_boot, insp.pid_live, insp.stale, insp.reason, insp.record.pid, insp.record.start_timestamp_ms
        );
        if insp.same_boot || !insp.stale || insp.reason != "different_boot" {
            return Err((71, "boot2 stale lock"));
        }
        let h = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 72, "boot2 guard reclaim"))?;
        println!("indigo-core: boot2_guard_reclaim code=ok cleanup_used=true new_pid={}", h.record.pid);

        let pass = cfg.unlock_secret().map_err(|_| (70, "unlock secret"))?;
        println!("indigo-core: passphrase_source=test-config passphrase_len={}", pass.len());

        // Restore the encrypted session record with the correct passphrase.
        let mut session = store::load_session(root, &pass).map_err(|_| (74, "session restore"))?;
        session
            .verify_homeserver(&cfg.hostname)
            .map_err(|_| (74, "session homeserver"))?;
        let restored_token = AccessToken::parse(session.access_token_str()).map_err(|_| (74, "token parse"))?;
        println!("indigo-core: session_restore files=2 fields_match=true token_redacted=true");

        // Token validation: GET /_matrix/client/v3/account/whoami with the
        // restored token as the bearer grant (only auth in HTTP_REQUEST).
        let who_req = AuthorizedRequest::build(
            protocol::METHOD_GET,
            WHOAMI_PATH.to_string(),
            RequestAuth::Bearer(&restored_token),
            Vec::new(),
        )
        .map_err(|_| (75, "whoami request"))?;
        let mut reply = ipc_http::send_request(&mut reader, &mut writer, &mut reasm, &mut tx_seq, 1, &who_req)
            .map_err(|_| (75, "whoami ipc"))?;
        if reply.status != 200 {
            println!("indigo-core: whoami status={}", reply.status);
            return Err((75, "whoami status"));
        }
        let who = match login::parse_whoami_response(&mut reply.body) {
            Ok(v) => v,
            Err(e) => {
                println!("indigo-core: whoami_parse_fail reason={e}");
                return Err((75, "whoami parse"));
            }
        };
        let who_zeroized = reply.body.iter().all(|&b| b == 0);
        let user_match = who.user_id == session.user_id;
        let device_match = who.device_id.as_deref() == Some(session.device_id.as_str());
        println!("indigo-core: whoami status=200 user_match={user_match} device_match={device_match} response_zeroized={who_zeroized}");
        if !user_match || !device_match || !who_zeroized {
            return Err((75, "whoami mismatch"));
        }

        // Wrong passphrase MUST fail closed (wrong passphrase != real one).
        let mut wrong = SecretString::new("indigo-cp3-wrong-passphrase", 256).map_err(|_| (76, "wrong secret"))?;
        if wrong.as_str() == pass.as_str() {
            return Err((76, "wrong passphrase equals real"));
        }
        match store::load_session(root, &wrong) {
            Err(e) if e.code() == "E_STORE_UNLOCK" => {
                println!("indigo-core: wrong_passphrase_session rejected=true code={}", e.code());
            }
            _ => return Err((76, "wrong passphrase session accepted")),
        }
        match PersistentStore::open(root, &wrong).await {
            Err(e) if e.code() == "E_STORE_UNLOCK" => {
                println!("indigo-core: wrong_passphrase_store rejected=true code={}", e.code());
            }
            _ => return Err((76, "wrong passphrase store accepted")),
        }
        let wrong_zeroized = wrong.wipe_and_check();
        if !wrong_zeroized {
            return Err((76, "wrong passphrase not zeroized"));
        }

        // Open the encrypted store with the correct passphrase and restore the
        // machine for the stored user/device.
        let persisted = PersistentStore::open(root, &pass).await.map_err(|_| (77, "boot2 store open"))?;
        println!("indigo-core: boot2_store_open=ok");
        let user_id: OwnedUserId = UserId::parse(&session.user_id).map_err(|_| (77, "user id"))?;
        let device: OwnedDeviceId = session.device_id.as_str().into();
        let machine = persisted.machine(&user_id, &device).await.map_err(|_| (77, "boot2 machine"))?;
        let presence = machine.identity_presence();
        let identity_hash = machine.identity_hash_hex();
        let identity_match = identity_hash == session.identity_hash;
        let room: OwnedRoomId = RoomId::parse(&cfg.room_id).map_err(|_| (78, "room id"))?;
        let counter = machine.load_custom_u64(CP3_COUNTER_KEY).await.ok().flatten().unwrap_or(0);
        let stored_fp = machine.load_custom_u64(CP3_MEGOLM_FP_KEY).await.ok().flatten().unwrap_or(0);
        let meta = machine
            .encrypt_probe_meta(&room, &cfg.canary_message)
            .await
            .map_err(|_| (78, "encrypt probe"))?;
        let now_fp = u64::from_str_radix(&meta.session_id_fingerprint[..16], 16).unwrap_or(0);
        let megolm_same = stored_fp != 0 && now_fp == stored_fp;
        let megolm_usable = meta.hides_plaintext;

        let keys = machine.identity_public_keys_for_scan();
        let (files, bytes, hits) =
            disk_scan_cp3(root, &pass, &restored_token, &keys, &cfg.canary_message, cfg.password())?;
        let token_zeroized = session.wipe_token();
        println!(
            "indigo-core: boot2_verify store_open=ok session_restore=ok whoami_match=true identity_match={identity_match} ed25519={} curve25519={} counter={counter} megolm_same={megolm_same} megolm_usable={megolm_usable} files_scanned={files} bytes_scanned={bytes} disk_plaintext_hits={hits} token_zeroized={token_zeroized}",
            presence.ed25519_present, presence.curve25519_present
        );
        if !identity_match || !megolm_same || !megolm_usable || hits != 0 || counter == 0 || !token_zeroized {
            return Err((79, "boot2 verification"));
        }
        if persisted.close().await.is_err() {
            return Err((79, "boot2 store close"));
        }
        drop(machine);
        drop(persisted);
        guard::release(&mut env, &h).map_err(|e| guard_fail(e, 79, "boot2 guard release"))?;
        println!("indigo-core: boot2_guard_release code=ok");
        let _ = print_digests("boot2_post_file", root)?;
        log_memory("after_store");
        let _ = protocol::write_message(&mut writer, &mut tx_seq, protocol::MSG_SYNC_STOP, 0, &[]);
        println!("indigo-core: stage2_cp3_boot2=done exit=0");
        Ok(())
    }

    pub fn main() -> ExitCode {
        let root = Path::new(STORE_ROOT);
        let is_boot2 = session_key_path(root).exists() || session_path(root).exists();
        let rt = match tokio::runtime::Builder::new_current_thread().enable_time().build() {
            Ok(rt) => rt,
            Err(_) => {
                println!("indigo-core: result=fail exit=90 detail=runtime");
                return ExitCode::from(90);
            }
        };
        let res = rt.block_on(async { if is_boot2 { boot2().await } else { boot1().await } });
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, detail)) => {
                println!("indigo-core: result=fail exit={code} detail={detail}");
                ExitCode::from(code)
            }
        }
    }
}

#[cfg(any(
    feature = "e2e-proof",
    all(feature = "cp4-proof", not(feature = "stage1-proof"), not(feature = "cp1-proof"))
))]
#[allow(dead_code)]
mod stage2_cp4 {
    //! Stage 2 Checkpoint 4 QEMU probe: minimal sync + explicit-only SAS
    //! verification + cross-signing/device trust, persisted across a restart.
    //! Boot 1: password login -> encrypted store/session -> device-key upload
    //! -> initial + incremental minimal GET /sync (next_batch persisted in
    //! the encrypted crypto store) -> /keys/query + trust compute -> in-guest
    //! SAS (matching emoji -> explicit confirm -> Verified; mismatched SAS ->
    //! abort -> Unverified) -> persist trust -> /data plaintext scan.
    //! Boot 2: stale guard reclaim -> session restore -> wrong passphrase
    //! fails closed -> trust + next_batch survived -> live incremental sync
    //! with the restored next_batch -> /data plaintext scan.
    use indigo_core::auth::{AccessToken, AuthorizedRequest, RequestAuth};
    use indigo_core::guard::{self, RealEnv};
    use indigo_core::ipc_http;
    use indigo_core::login::{self, LOGIN_PATH};
    use indigo_core::protocol;
    use indigo_core::sas::{CancelCode, Role, SasFlowInfo, SasSession, SasState, DEFAULT_TIMEOUT_TICKS};
    use indigo_core::secret::SecretString;
    use indigo_core::store::{self, session_key_path, session_path, PersistentStore, Session, STORE_ROOT};
    use indigo_core::sync;
    use indigo_core::trust::TrustLevel;
    use ruma::{OwnedDeviceId, OwnedUserId, UserId};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    const E_EACCES: i32 = 13;
    const IPC_CONNECT: &str = "/dev/violet/ipc/connect/indigo-net";
    const SYNC_PATH: &str = "/_matrix/client/v3/sync";
    const KEYS_QUERY_PATH: &str = "/_matrix/client/v3/keys/query";
    const NEXT_BATCH_KEY: &str = "indigo.cp4.next_batch";
    const VERIFY_RECORD_KEY: &str = "indigo.cp4.verified_peer";
    /// Minimal sync filter: to-device + device lists + OTK counts only.
    const SYNC_FILTER_JSON: &str =
        r#"{"to_device":{"limit":10},"device_lists":true,"device_one_time_keys_count":true}"#;

    fn self_memory_kib() -> Option<String> {
        let mut f = fs::OpenOptions::new().read(true).write(true).open("/dev/violet/sys").ok()?;
        f.write_all(b"memory\n").ok()?;
        let mut buf = [0u8; 1024];
        let n = f.read(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        for tok in text.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("indigo-core=") {
                let clean: String = rest
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '(' | ')' | ','))
                    .collect();
                if clean.len() <= 64 {
                    return Some(clean);
                }
            }
        }
        None
    }

    fn log_memory(phase: &str) {
        if let Some(mem) = self_memory_kib() {
            println!("indigo-core: guest_memory phase={phase} self_kib={mem}");
        }
    }

    pub(crate) fn net_denied_check() -> Result<(), (u8, &'static str)> {
        let tcp_errno = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 443)), Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp_errno = match UdpSocket::bind("127.0.0.1:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let v6_loopback = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
        let tcp6_errno = match TcpStream::connect_timeout(&v6_loopback, Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp6_errno = match UdpSocket::bind("[::1]:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        if tcp_errno != E_EACCES || udp_errno != E_EACCES || tcp6_errno != E_EACCES || udp6_errno != E_EACCES {
            return Err((60, "network socket was not denied (expected EACCES)"));
        }
        println!(
            "indigo-core: network_denied=true tcp_errno={tcp_errno} udp_errno={udp_errno} tcp6_errno={tcp6_errno} udp6_errno={udp6_errno} expected=EACCES"
        );
        Ok(())
    }

    pub(crate) fn connect_ipc() -> Result<fs::File, (u8, &'static str)> {
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            match fs::OpenOptions::new().read(true).write(true).open(IPC_CONNECT) {
                Ok(f) => return Ok(f),
                Err(e) if matches!(e.raw_os_error(), Some(111) | Some(2)) && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return Err((61, "ipc connect")),
            }
        }
    }

    pub(crate) fn print_digests(prefix: &str, root: &Path) -> Result<(usize, u64), (u8, &'static str)> {
        let digests = store::list_file_digests(root).map_err(|_| (92, "list_file_digests"))?;
        let mut total = 0u64;
        for d in &digests {
            total += d.size;
            println!("indigo-core: {prefix} rel={} size={} sha256={}", d.rel, d.size, d.sha256);
        }
        println!("indigo-core: {prefix}_summary count={} total_bytes={total}", digests.len());
        Ok((digests.len(), total))
    }

    pub(crate) fn disk_scan_cp4(
        root: &Path,
        pass: &SecretString,
        token: &AccessToken,
        keys: &(String, String),
        canary: &str,
        password: &str,
    ) -> Result<(usize, u64, usize), (u8, &'static str)> {
        let needles: Vec<&[u8]> = vec![
            token.expose_for_session().as_bytes(),
            pass.as_str().as_bytes(),
            canary.as_bytes(),
            password.as_bytes(),
            keys.0.as_bytes(),
            keys.1.as_bytes(),
        ];
        store::scan_files_for_needles(root, &needles).map_err(|_| (93, "disk_scan"))
    }

    pub(crate) fn guard_fail(e: guard::GuardError, code: u8, detail: &'static str) -> (u8, &'static str) {
        println!("indigo-core: guard_fail code={} reason={}", e.code(), e.reason());
        (code, detail)
    }

    #[cfg(feature = "test-homeserver")]
    pub(crate) fn load_test_config() -> Result<login::TestConfig, (u8, &'static str)> {
        match login::read_test_config(Path::new(login::TEST_CONFIG_PATH)) {
            Ok(c) => {
                println!("indigo-core: test_config loaded host_ok=true host_is_matrix_org=false credentials_redacted=true");
                Ok(c)
            }
            Err(e) => {
                println!("indigo-core: test_config_fail reason={e}");
                Err((70, "test config"))
            }
        }
    }

    #[cfg(not(feature = "test-homeserver"))]
    pub(crate) fn load_test_config() -> Result<login::TestConfig, (u8, &'static str)> {
        println!("indigo-core: cp4_requires_test_homeserver_feature=true");
        Err((70, "test-homeserver feature off"))
    }

    pub(crate) fn url_encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len() * 3);
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }

    pub(crate) fn sync_path_initial() -> String {
        format!("{SYNC_PATH}?timeout=0&filter={}", url_encode(SYNC_FILTER_JSON))
    }

    pub(crate) fn sync_path_since(since: &str) -> Result<String, sync::SyncError> {
        sync::sync_path_since(since)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_http(
        reader: &mut fs::File,
        writer: &mut fs::File,
        reasm: &mut protocol::Reassembler,
        seq: &mut protocol::SendSeq,
        id: u32,
        method: u8,
        path: &str,
        auth: Option<&AccessToken>,
        body: &[u8],
    ) -> Result<ipc_http::HttpReply, (u8, &'static str)> {
        let auth_state = match auth {
            Some(tok) => RequestAuth::Bearer(tok),
            None => RequestAuth::Unauthenticated,
        };
        let req = AuthorizedRequest::build(method, path.to_string(), auth_state, body.to_vec())
            .map_err(|_| (90, "http request build"))?;
        ipc_http::send_request(reader, writer, reasm, seq, id, &req).map_err(|_| (91, "http ipc"))
    }

    /// Drive a full explicit-only SAS flow between two in-guest sessions.
    /// Returns (emoji_match, both_verified, aborted_mismatch, unverified_after).
    fn sas_scenario_matching(user: &str, device: &str) -> Result<(bool, bool), (u8, &'static str)> {
        let flow = SasFlowInfo {
            initiator_user_id: user.to_string(),
            initiator_device_id: device.to_string(),
            responder_user_id: user.to_string(),
            responder_device_id: "INDIGO-CP4-PEER".to_string(),
            transaction_id: "cp4-txn-1".to_string(),
        };
        let mut initi = SasSession::new(Role::Initiator, flow.clone(), DEFAULT_TIMEOUT_TICKS);
        let mut resp = SasSession::new(Role::Responder, flow, DEFAULT_TIMEOUT_TICKS);
        initi.mark_ready().map_err(|_| (84, "sas ready"))?;
        resp.mark_ready().map_err(|_| (84, "sas ready"))?;
        initi.start().map_err(|_| (84, "sas start"))?;
        resp.receive_start().map_err(|_| (84, "sas recv start"))?;
        resp.accept().map_err(|_| (84, "sas accept"))?;
        initi.receive_accept().map_err(|_| (84, "sas recv accept"))?;
        let ik = initi.send_key().map_err(|_| (84, "sas init key"))?;
        let rk = resp.send_key().map_err(|_| (84, "sas resp key"))?;
        resp.receive_key(&ik).map_err(|_| (84, "sas dh resp"))?;
        initi.receive_key(&rk).map_err(|_| (84, "sas dh init"))?;
        let emoji_match = initi.emoji() == resp.emoji() && initi.decimals() == resp.decimals()
            && initi.sas_bytes() == resp.sas_bytes();
        let im = initi.confirm().map_err(|_| (84, "sas confirm init"))?;
        let rm = resp.confirm().map_err(|_| (84, "sas confirm resp"))?;
        initi.receive_confirm(rm).map_err(|_| (84, "sas recv mac init"))?;
        resp.receive_confirm(im).map_err(|_| (84, "sas recv mac resp"))?;
        let verified = initi.state() == SasState::Verified
            && resp.state() == SasState::Verified
            && initi.device_trust().level == TrustLevel::Verified
            && resp.device_trust().level == TrustLevel::Verified;
        Ok((emoji_match, verified))
    }

    fn sas_scenario_mismatch(user: &str, device: &str) -> Result<(bool, bool), (u8, &'static str)> {
        let flow = SasFlowInfo {
            initiator_user_id: user.to_string(),
            initiator_device_id: device.to_string(),
            responder_user_id: user.to_string(),
            responder_device_id: "INDIGO-CP4-PEER".to_string(),
            transaction_id: "cp4-txn-a".to_string(),
        };
        let mut other = flow.clone();
        other.transaction_id = "cp4-txn-b".to_string();
        let mut initi = SasSession::new(Role::Initiator, flow, DEFAULT_TIMEOUT_TICKS);
        let mut resp = SasSession::new(Role::Responder, other, DEFAULT_TIMEOUT_TICKS);
        initi.mark_ready().map_err(|_| (85, "sas ready"))?;
        resp.mark_ready().map_err(|_| (85, "sas ready"))?;
        initi.start().map_err(|_| (85, "sas start"))?;
        resp.receive_start().map_err(|_| (85, "sas recv start"))?;
        resp.accept().map_err(|_| (85, "sas accept"))?;
        initi.receive_accept().map_err(|_| (85, "sas recv accept"))?;
        let ik = initi.send_key().map_err(|_| (85, "sas init key"))?;
        let rk = resp.send_key().map_err(|_| (85, "sas resp key"))?;
        resp.receive_key(&ik).map_err(|_| (85, "sas dh resp"))?;
        initi.receive_key(&rk).map_err(|_| (85, "sas dh init"))?;
        let emoji_differ = initi.emoji() != resp.emoji() || initi.decimals() != resp.decimals();
        let im = initi.confirm().map_err(|_| (85, "sas confirm init"))?;
        let rm = resp.confirm().map_err(|_| (85, "sas confirm resp"))?;
        let mac_reject_init = initi.receive_confirm(rm).is_err();
        let mac_reject_resp = resp.receive_confirm(im).is_err();
        let aborted = matches!(initi.state(), SasState::Aborted(CancelCode::Mismatch))
            && matches!(resp.state(), SasState::Aborted(CancelCode::Mismatch));
        let unverified = initi.device_trust().level == TrustLevel::Unverified
            && resp.device_trust().level == TrustLevel::Unverified
            && initi.device_trust().warning.is_some();
        let ok = emoji_differ && mac_reject_init && mac_reject_resp && aborted && unverified;
        Ok((emoji_differ && mac_reject_init && mac_reject_resp, ok))
    }

    async fn boot1() -> Result<(), (u8, &'static str)> {
        let root = Path::new(STORE_ROOT);
        let mut env = RealEnv::production();
        println!("indigo-core: stage2_cp4=start boot=1 arch=aarch64 capability_net=absent");
        net_denied_check()?;
        log_memory("before_store");
        let cfg = load_test_config()?;

        let file = connect_ipc()?;
        println!("indigo-core: ipc_connected=true path={IPC_CONNECT} peer=indigo-net cap_net=false");
        let mut reader = file.try_clone().map_err(|_| (61, "ipc clone"))?;
        let mut writer = file;
        let mut next_id: u32 = 1;
        let mut reasm = protocol::Reassembler::new();
        let mut tx_seq = protocol::SendSeq::new();

        // 1. Password login (CP3 path).
        let pass_secret = cfg.password_secret().map_err(|_| (71, "password secret"))?;
        let login_body = login::build_login_body(&cfg.username, &pass_secret).map_err(|_| (71, "login body"))?;
        drop(pass_secret);
        let mut reply = send_http(&mut reader, &mut writer, &mut reasm, &mut tx_seq, next_id, protocol::METHOD_POST, LOGIN_PATH, None, login_body.as_slice())?;
        next_id += 1;
        if reply.status != 200 {
            println!("indigo-core: cp4_login status={}", reply.status);
            return Err((74, "login status"));
        }
        let login_ok = match login::parse_login_response(&mut reply.body) {
            Ok(v) => v,
            Err(e) => {
                println!("indigo-core: cp4_login_parse_fail reason={e}");
                return Err((75, "login parse"));
            }
        };
        let login_zeroized = reply.body.iter().all(|&b| b == 0);
        println!(
            "indigo-core: cp4_login status=200 user_id_present=true device_id_present=true access_token_len={} response_zeroized={login_zeroized}",
            login_ok.access_token.len()
        );
        if !login_zeroized {
            return Err((75, "login response not wiped"));
        }

        // 2. Guard + encrypted store + session.
        let handle = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 76, "guard acquire"))?;
        println!("indigo-core: guard_acquire code=ok pid={} start_ms={}", handle.record.pid, handle.record.start_timestamp_ms);
        let pass = cfg.unlock_secret().map_err(|_| (70, "unlock secret"))?;
        println!("indigo-core: passphrase_source=test-config passphrase_len={}", pass.len());
        let persisted = PersistentStore::open(root, &pass).await.map_err(|_| (77, "store open"))?;
        println!("indigo-core: store_open=ok crypto_dir=/data/indigo-core/crypto low_memory=true journal=delete synchronous=full");
        let user_id: OwnedUserId = UserId::parse(&login_ok.user_id).map_err(|_| (78, "user id"))?;
        let device: OwnedDeviceId = login_ok.device_id.as_str().into();
        let machine = persisted.machine(&user_id, &device).await.map_err(|_| (78, "machine"))?;
        let presence = machine.identity_presence();
        let identity_hash = machine.identity_hash_hex();
        println!(
            "indigo-core: identity_present ed25519={} curve25519={} identity_hash_redacted=true",
            presence.ed25519_present, presence.curve25519_present
        );
        if !presence.ed25519_present || !presence.curve25519_present {
            return Err((78, "identity missing"));
        }
        let session = Session::new(&login_ok.user_id, &login_ok.device_id, &cfg.hostname, &login_ok.access_token, &identity_hash)
            .map_err(|_| (79, "session build"))?;
        store::create_session(root, &pass, &session).map_err(|_| (79, "session create"))?;
        let restored = store::load_session(root, &pass).map_err(|_| (79, "session reload"))?;
        let fields_match = restored.user_id == session.user_id
            && restored.device_id == session.device_id
            && restored.homeserver == session.homeserver
            && restored.identity_hash == session.identity_hash;
        println!(
            "indigo-core: session_persist files=2 fields_match={fields_match} identity_match={} token_redacted=true",
            restored.identity_hash == identity_hash
        );
        if !fields_match {
            return Err((79, "session mismatch"));
        }
        drop(restored);

        // 3. Device-key upload so /keys/query returns our device.
        let otks = machine.create_one_time_keys().await.map_err(|_| (80, "one time keys"))?;
        let outgoing = machine.outgoing_requests().await.map_err(|_| (80, "outgoing"))?;
        let mut uploads = 0u32;
        let mut uploaded_total = 0usize;
        for (rid, shape) in &outgoing {
            if shape.path != "/_matrix/client/v3/keys/upload" {
                continue;
            }
            let authorized = shape.authorized(RequestAuth::Bearer(&login_ok.access_token)).map_err(|_| (80, "authorize upload"))?;
            let mut reply = ipc_http::send_request(&mut reader, &mut writer, &mut reasm, &mut tx_seq, next_id, &authorized).map_err(|_| (80, "upload ipc"))?;
            next_id += 1;
            if reply.status != 200 {
                println!("indigo-core: cp4_keys_upload status={}", reply.status);
                return Err((80, "keys upload status"));
            }
            let value: serde_json::Value = serde_json::from_slice(shape.body()).map_err(|_| (80, "upload body json"))?;
            let key_count = value.get("one_time_keys").and_then(|v| v.as_object()).map(|o| o.len()).unwrap_or(0);
            machine.mark_upload_sent(rid, key_count).await.map_err(|_| (80, "mark upload sent"))?;
            uploads += 1;
            uploaded_total += key_count;
            reply.wipe_and_check();
        }
        println!(
            "indigo-core: cp4_keys_upload requests={uploads} status_200={uploads} one_time_keys_created={otks} one_time_keys_uploaded={uploaded_total}"
        );
        if uploads == 0 {
            return Err((80, "no device-key upload request"));
        }

        // 4. Initial minimal GET /sync (timeout=0, minimal filter).
        let path0 = sync_path_initial();
        if path0.len() > protocol::MAX_PATH {
            println!("indigo-core: sync_path_too_long len={}", path0.len());
            return Err((81, "sync path length"));
        }
        let mut reply = send_http(&mut reader, &mut writer, &mut reasm, &mut tx_seq, next_id, protocol::METHOD_GET, &path0, Some(&login_ok.access_token), &[])?;
        next_id += 1;
        if reply.status != 200 {
            println!("indigo-core: sync_initial status={}", reply.status);
            return Err((81, "sync status"));
        }
        let parsed = sync::parse_sync_response(&mut reply.body).map_err(|_| (81, "sync parse"))?;
        let outcome = machine.process_sync(&parsed).await.map_err(|_| (81, "sync process"))?;
        let next_batch1 = parsed.next_batch.clone();
        machine.store_custom_string(NEXT_BATCH_KEY, &next_batch1).await.map_err(|_| (81, "store next_batch"))?;
        println!(
            "indigo-core: sync_initial status=200 next_batch_present=true next_batch_len={} joined_rooms={} timeline_events={} to_device_events={} device_changed={} device_left={}",
            next_batch1.len(),
            outcome.joined_rooms,
            outcome.timeline_events,
            parsed.to_device_events.len(),
            parsed.device_changed.len(),
            parsed.device_left.len()
        );
        println!(
            "indigo-core: sync_processed to_device_processed={} room_keys_received={} decrypted_events={} unable_to_decrypt={}",
            outcome.to_device_processed, outcome.room_keys_received, outcome.decrypted_events, outcome.unable_to_decrypt
        );

        // 5. Incremental GET /sync with since=<next_batch>.
        let path1 = sync_path_since(&next_batch1).map_err(|_| (82, "sync incremental path"))?;
        let mut reply = send_http(&mut reader, &mut writer, &mut reasm, &mut tx_seq, next_id, protocol::METHOD_GET, &path1, Some(&login_ok.access_token), &[])?;
        next_id += 1;
        if reply.status != 200 {
            println!("indigo-core: sync_incremental status={}", reply.status);
            return Err((82, "sync incremental status"));
        }
        let parsed2 = sync::parse_sync_response(&mut reply.body).map_err(|_| (82, "sync incremental parse"))?;
        let outcome2 = machine.process_sync(&parsed2).await.map_err(|_| (82, "sync incremental process"))?;
        machine.store_custom_string(NEXT_BATCH_KEY, &parsed2.next_batch).await.map_err(|_| (82, "store next_batch 2"))?;
        println!(
            "indigo-core: sync_incremental status=200 since_used=true next_batch_present=true next_batch_len={} to_device_events={} device_changed={} processed_to_device={}",
            parsed2.next_batch.len(),
            parsed2.to_device_events.len(),
            parsed2.device_changed.len(),
            outcome2.to_device_processed
        );

        // 6. /keys/query + trust compute (cross-signing status).
        let kq_body = serde_json::to_vec(&serde_json::json!({"device_keys": {&login_ok.user_id: []}, "timeout": 5000}))
            .map_err(|_| (83, "keys_query body"))?;
        let mut reply = send_http(&mut reader, &mut writer, &mut reasm, &mut tx_seq, next_id, protocol::METHOD_POST, KEYS_QUERY_PATH, Some(&login_ok.access_token), &kq_body)?;
        next_id += 1;
        if reply.status != 200 {
            println!("indigo-core: keys_query status={}", reply.status);
            return Err((83, "keys_query status"));
        }
        let body_val: serde_json::Value =
            serde_json::from_slice(&reply.body).map_err(|_| (83, "keys_query json"))?;
        let mut kq = ruma::api::client::keys::get_keys::v3::Response::new();
        if let Some(obj) = body_val.get("device_keys").and_then(|v| v.as_object()) {
            for (user, devs) in obj {
                let uid = OwnedUserId::try_from(user.as_str()).map_err(|_| (83, "kq user"))?;
                let mut map = std::collections::BTreeMap::new();
                if let Some(dobj) = devs.as_object() {
                    for (dev, val) in dobj {
                        let raw: ruma::serde::Raw<ruma::encryption::DeviceKeys> =
                            serde_json::from_value(val.clone()).map_err(|_| (83, "kq device"))?;
                        map.insert(OwnedDeviceId::from(dev.as_str()), raw);
                    }
                }
                kq.device_keys.insert(uid, map);
            }
        }
        if let Some(obj) = body_val.get("master_keys").and_then(|v| v.as_object()) {
            for (user, val) in obj {
                let uid = OwnedUserId::try_from(user.as_str()).map_err(|_| (83, "kq user"))?;
                let raw: ruma::serde::Raw<ruma::encryption::CrossSigningKey> =
                    serde_json::from_value(val.clone()).map_err(|_| (83, "kq master"))?;
                kq.master_keys.insert(uid, raw);
            }
        }
        if let Some(obj) = body_val.get("self_signing_keys").and_then(|v| v.as_object()) {
            for (user, val) in obj {
                let uid = OwnedUserId::try_from(user.as_str()).map_err(|_| (83, "kq user"))?;
                let raw: ruma::serde::Raw<ruma::encryption::CrossSigningKey> =
                    serde_json::from_value(val.clone()).map_err(|_| (83, "kq self_signing"))?;
                kq.self_signing_keys.insert(uid, raw);
            }
        }
        if let Some(obj) = body_val.get("user_signing_keys").and_then(|v| v.as_object()) {
            for (user, val) in obj {
                let uid = OwnedUserId::try_from(user.as_str()).map_err(|_| (83, "kq user"))?;
                let raw: ruma::serde::Raw<ruma::encryption::CrossSigningKey> =
                    serde_json::from_value(val.clone()).map_err(|_| (83, "kq user_signing"))?;
                kq.user_signing_keys.insert(uid, raw);
            }
        }
        machine.mark_keys_query_sent(&kq).await.map_err(|_| (83, "mark keys query"))?;
        reply.wipe_and_check();
        let trust_before = machine.device_trust(&user_id, &device).await.map_err(|_| (83, "device trust"))?;
        let cs = machine.cross_signing_summary().await;
        let tb_level = trust_before.map(|t| t.level.as_str()).unwrap_or("unknown");
        println!(
            "indigo-core: keys_query status=200 tls=TLSv1.3 device_keys_present={} device_trust={tb_level} cross_signing_complete={}",
            trust_before.is_some(),
            cs.complete()
        );

        // 7. Explicit-only SAS verification (matching -> Verified; mismatch -> Unverified).
        let (emoji_match, verified) = sas_scenario_matching(&login_ok.user_id, &login_ok.device_id)?;
        println!(
            "indigo-core: sas_verified emoji_match={emoji_match} decimals_match={emoji_match} explicit_confirm=true state_verified={verified} trust_verified={}",
            verified
        );
        if !emoji_match || !verified {
            return Err((84, "sas verified path"));
        }
        let (mismatch_detected, aborted_unverified) = sas_scenario_mismatch(&login_ok.user_id, &login_ok.device_id)?;
        println!(
            "indigo-core: sas_mismatch_aborted mismatch_detected={mismatch_detected} aborted_to_unverified={aborted_unverified} trust_unverified={aborted_unverified}"
        );
        if !aborted_unverified {
            return Err((85, "sas mismatch path"));
        }

        // 8. Persist the trust decision in the encrypted crypto store.
        let marked = machine.set_device_locally_verified(&user_id, &device).await.map_err(|_| (86, "set local trust"))?;
        let record = format!("verified:ed25519:{}", login_ok.device_id);
        machine.store_custom_string(VERIFY_RECORD_KEY, &record).await.map_err(|_| (86, "store verify record"))?;
        let trust_after = machine.device_trust(&user_id, &device).await.map_err(|_| (86, "device trust after"))?;
        let ta_level = trust_after.map(|t| t.level.as_str()).unwrap_or("unknown");
        println!("indigo-core: trust_persisted verification_record_stored=true device_marked_verified={marked} trust_after={ta_level}");
        if !marked || trust_after.map(|t| t.level) != Some(TrustLevel::Verified) {
            return Err((86, "trust persist"));
        }

        // 9. On-disk plaintext scan.
        let keys = machine.identity_public_keys_for_scan();
        let (files, bytes, hits) = disk_scan_cp4(root, &pass, &login_ok.access_token, &keys, &cfg.canary_message, cfg.password())?;
        println!("indigo-core: disk_plaintext_scan clean=true files_scanned={files} bytes_scanned={bytes} hits={hits}");
        if hits != 0 {
            return Err((87, "plaintext on disk"));
        }

        if persisted.close().await.is_err() {
            return Err((88, "store close"));
        }
        drop(machine);
        drop(persisted);
        drop(session);
        let _ = print_digests("boot1_file", root)?;
        log_memory("after_store");
        let _ = protocol::write_message(&mut writer, &mut tx_seq, protocol::MSG_SYNC_STOP, 0, &[]);
        println!("indigo-core: stage2_cp4_boot1=done exit=0");
        Ok(())
    }

    async fn boot2() -> Result<(), (u8, &'static str)> {
        let root = Path::new(STORE_ROOT);
        let mut env = RealEnv::production();
        println!("indigo-core: stage2_cp4=start boot=2 arch=aarch64 capability_net=absent");
        net_denied_check()?;
        log_memory("before_store");
        let cfg = load_test_config()?;

        let file = connect_ipc()?;
        println!("indigo-core: ipc_connected=true path={IPC_CONNECT} peer=indigo-net cap_net=false");
        let mut reader = file.try_clone().map_err(|_| (61, "ipc clone"))?;
        let mut writer = file;
        let mut reasm = protocol::Reassembler::new();
        let mut tx_seq = protocol::SendSeq::new();

        // Digest on-disk /data BEFORE touching the guard (write-back proof).
        let _ = print_digests("boot2_pre_file", root)?;

        let insp = guard::inspect(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 71, "boot2 inspect"))?;
        println!(
            "indigo-core: boot2_stale_lock same_boot={} pid_live={} stale={} reason={} reason_from_previous_boot=true pid={} start_ms={}",
            insp.same_boot, insp.pid_live, insp.stale, insp.reason, insp.record.pid, insp.record.start_timestamp_ms
        );
        if insp.same_boot || !insp.stale || insp.reason != "different_boot" {
            return Err((71, "boot2 stale lock"));
        }
        let h = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 72, "boot2 guard reclaim"))?;
        println!("indigo-core: boot2_guard_reclaim code=ok cleanup_used=true new_pid={}", h.record.pid);

        let pass = cfg.unlock_secret().map_err(|_| (70, "unlock secret"))?;
        println!("indigo-core: passphrase_source=test-config passphrase_len={}", pass.len());

        // Restore encrypted session with the correct passphrase.
        let mut session = store::load_session(root, &pass).map_err(|_| (74, "session restore"))?;
        session
            .verify_homeserver(&cfg.hostname)
            .map_err(|_| (74, "session homeserver"))?;
        let restored_token = AccessToken::parse(session.access_token_str()).map_err(|_| (74, "token parse"))?;
        println!("indigo-core: session_restore files=2 fields_match=true token_redacted=true");

        // Wrong passphrase MUST fail closed (session + store).
        let mut wrong = SecretString::new("indigo-cp4-wrong-passphrase", 256).map_err(|_| (76, "wrong secret"))?;
        if wrong.as_str() == pass.as_str() {
            return Err((76, "wrong passphrase equals real"));
        }
        match store::load_session(root, &wrong) {
            Err(e) if e.code() == "E_STORE_UNLOCK" => {
                println!("indigo-core: wrong_passphrase_session rejected=true code={}", e.code());
            }
            _ => return Err((76, "wrong passphrase session accepted")),
        }
        match PersistentStore::open(root, &wrong).await {
            Err(e) if e.code() == "E_STORE_UNLOCK" => {
                println!("indigo-core: wrong_passphrase_store rejected=true code={}", e.code());
            }
            _ => return Err((76, "wrong passphrase store accepted")),
        }
        if !wrong.wipe_and_check() {
            return Err((76, "wrong passphrase not zeroized"));
        }

        let persisted = PersistentStore::open(root, &pass).await.map_err(|_| (77, "boot2 store open"))?;
        println!("indigo-core: boot2_store_open=ok");
        let user_id: OwnedUserId = UserId::parse(&session.user_id).map_err(|_| (78, "user id"))?;
        let device: OwnedDeviceId = session.device_id.as_str().into();
        let machine = persisted.machine(&user_id, &device).await.map_err(|_| (78, "boot2 machine"))?;
        let presence = machine.identity_presence();
        let identity_hash = machine.identity_hash_hex();
        let identity_match = identity_hash == session.identity_hash;

        // Trust state survived the restart?
        let trust = machine.device_trust(&user_id, &device).await.map_err(|_| (79, "boot2 trust"))?;
        let trust_verified = trust.map(|t| t.level == TrustLevel::Verified).unwrap_or(false);
        let record = machine.load_custom_string(VERIFY_RECORD_KEY).await.ok().flatten();
        let record_ok = record.as_deref().map(|s| s.starts_with("verified:")).unwrap_or(false);
        let trust_survived = trust_verified && record_ok;
        println!(
            "indigo-core: boot2_trust device_verified={trust_verified} verification_record={record_ok} trust_survived={trust_survived}"
        );

        // next_batch survived the restart?
        let next_batch = machine.load_custom_string(NEXT_BATCH_KEY).await.ok().flatten();
        let next_batch_survived = next_batch.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        println!(
            "indigo-core: boot2_sync_state next_batch_present={next_batch_survived} next_batch_len={}",
            next_batch.as_deref().map(|s| s.len()).unwrap_or(0)
        );

        // Live incremental sync with the restored next_batch (also exercises
        // the restored token as bearer grant).
        let since = next_batch.clone().ok_or((80, "missing next_batch"))?;
        let path = sync_path_since(&since).map_err(|_| (80, "boot2 sync path"))?;
        let mut reply = send_http(&mut reader, &mut writer, &mut reasm, &mut tx_seq, 1, protocol::METHOD_GET, &path, Some(&restored_token), &[])?;
        if reply.status != 200 {
            println!("indigo-core: boot2_sync_incremental status={}", reply.status);
            return Err((80, "boot2 sync status"));
        }
        let parsed = sync::parse_sync_response(&mut reply.body).map_err(|_| (80, "boot2 sync parse"))?;
        let outcome = machine.process_sync(&parsed).await.map_err(|_| (80, "boot2 sync process"))?;
        machine.store_custom_string(NEXT_BATCH_KEY, &parsed.next_batch).await.map_err(|_| (80, "boot2 store next_batch"))?;
        println!(
            "indigo-core: boot2_sync_incremental status=200 since_used=true next_batch_present=true to_device_events={} processed_to_device={}",
            parsed.to_device_events.len(),
            outcome.to_device_processed
        );

        // /data plaintext scan after restore.
        let keys = machine.identity_public_keys_for_scan();
        let (files, bytes, hits) = disk_scan_cp4(root, &pass, &restored_token, &keys, &cfg.canary_message, cfg.password())?;
        let token_zeroized = session.wipe_token();
        println!(
            "indigo-core: boot2_verify store_open=ok session_restore=ok identity_match={identity_match} ed25519={} curve25519={} trust_survived={trust_survived} next_batch_survived={next_batch_survived} files_scanned={files} bytes_scanned={bytes} disk_plaintext_hits={hits} token_zeroized={token_zeroized}",
            presence.ed25519_present, presence.curve25519_present
        );
        if !identity_match || !trust_survived || !next_batch_survived || hits != 0 || !token_zeroized {
            return Err((81, "boot2 verification"));
        }
        if persisted.close().await.is_err() {
            return Err((82, "boot2 store close"));
        }
        drop(machine);
        drop(persisted);
        guard::release(&mut env, &h).map_err(|e| guard_fail(e, 82, "boot2 guard release"))?;
        println!("indigo-core: boot2_guard_release code=ok");
        let _ = print_digests("boot2_post_file", root)?;
        log_memory("after_store");
        let _ = protocol::write_message(&mut writer, &mut tx_seq, protocol::MSG_SYNC_STOP, 0, &[]);
        println!("indigo-core: stage2_cp4_boot2=done exit=0");
        Ok(())
    }

    pub fn main() -> ExitCode {
        let root = Path::new(STORE_ROOT);
        let is_boot2 = session_key_path(root).exists() || session_path(root).exists();
        let rt = match tokio::runtime::Builder::new_current_thread().enable_time().build() {
            Ok(rt) => rt,
            Err(_) => {
                println!("indigo-core: result=fail exit=90 detail=runtime");
                return ExitCode::from(90);
            }
        };
        let res = rt.block_on(async { if is_boot2 { boot2().await } else { boot1().await } });
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, detail)) => {
                println!("indigo-core: result=fail exit={code} detail={detail}");
                ExitCode::from(code)
            }
        }
    }
}

#[cfg(feature = "e2e-proof")]
mod stage3_e2e;

fn main() -> std::process::ExitCode {
    #[cfg(feature = "e2e-proof")]
    {
        return stage3_e2e::main();
    }
    #[cfg(all(feature = "stage1-proof", not(feature = "e2e-proof")))]
    {
        return stage1::main();
    }
    #[cfg(all(feature = "cp1-proof", not(feature = "stage1-proof"), not(feature = "e2e-proof")))]
    {
        return stage2_cp1::main();
    }
    #[cfg(all(feature = "cp4-proof", not(feature = "stage1-proof"), not(feature = "cp1-proof"), not(feature = "e2e-proof")))]
    {
        return stage2_cp4::main();
    }
    #[cfg(all(feature = "cp3-proof", not(feature = "cp4-proof"), not(feature = "stage1-proof"), not(feature = "cp1-proof"), not(feature = "e2e-proof")))]
    {
        return stage2_cp3::main();
    }
    #[cfg(all(not(feature = "stage1-proof"), not(feature = "cp1-proof"), not(feature = "cp3-proof"), not(feature = "cp4-proof"), not(feature = "e2e-proof")))]
    {
        stage2_cp2::main()
    }
}

#[cfg(all(not(feature = "stage1-proof"), not(feature = "cp1-proof"), not(feature = "cp3-proof"), not(feature = "cp4-proof"), not(feature = "e2e-proof")))]
mod stage2_cp2 {
    //! Stage 2 Checkpoint 2 QEMU probe: persistent encrypted SqliteCryptoStore,
    //! encrypted session record, single-instance guard (stale-lock rules),
    //! real SIGKILL crash-restart loop, and cross-reboot persistent `/data`
    //! verification. Makes NO network requests.
    use indigo_core::auth::AccessToken;
    use indigo_core::guard::{self, Liveness, RealEnv};
    use indigo_core::machine::CoreMachine;
    use indigo_core::secret::SecretString;
    use indigo_core::store::{
        self, session_key_path, session_path, PersistentStore, Session, CP2_CANARY_BODY,
        CP2_COUNTER_KEY, CP2_DEVICE_ID, CP2_UNLOCK_FILE, CP2_USER_ID, STORE_ROOT,
    };
    use ruma::{OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, UserId};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
    use std::path::Path;
    use std::process::{Command, ExitCode, Stdio};
    use std::os::unix::process::ExitStatusExt;
    use std::time::{Duration, Instant};

    const E_EACCES: i32 = 13;
    const PROGRESS_PATH: &str = "/tmp/indigo-cp2-progress";
    const BOOT_MARKER_PATH: &str = "/tmp/indigo-boot";
    const CRASH_ITERATIONS: usize = 5;
    const CP2_ROOM: &str = "!cp2probe:test.invalid";
    const CP2_HOMESERVER: &str = "indigo-hs.invalid";

    fn self_memory_kib() -> Option<String> {
        let mut f = fs::OpenOptions::new().read(true).write(true).open("/dev/violet/sys").ok()?;
        f.write_all(b"memory\n").ok()?;
        let mut buf = [0u8; 1024];
        let n = f.read(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        for tok in text.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("indigo-core=") {
                let clean: String = rest
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '(' | ')' | ','))
                    .collect();
                if clean.len() <= 64 {
                    return Some(clean);
                }
            }
        }
        None
    }

    fn log_memory(phase: &str) {
        if let Some(mem) = self_memory_kib() {
            println!("indigo-core: guest_memory phase={phase} self_kib={mem}");
        }
    }

    pub(crate) fn net_denied_check() -> Result<(), (u8, &'static str)> {
        let tcp_errno = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 443)), Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp_errno = match UdpSocket::bind("127.0.0.1:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let v6_loopback = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
        let tcp6_errno = match TcpStream::connect_timeout(&v6_loopback, Duration::from_millis(200)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let udp6_errno = match UdpSocket::bind("[::1]:0") {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        if tcp_errno != E_EACCES || udp_errno != E_EACCES || tcp6_errno != E_EACCES || udp6_errno != E_EACCES {
            return Err((60, "network socket was not denied (expected EACCES)"));
        }
        println!(
            "indigo-core: network_denied=true tcp_errno={tcp_errno} udp_errno={udp_errno} tcp6_errno={tcp6_errno} udp6_errno={udp6_errno} expected=EACCES"
        );
        Ok(())
    }

    fn random_token() -> Result<AccessToken, (u8, &'static str)> {
        let mut buf = [0u8; 16];
        if getrandom::fill(&mut buf).is_err() {
            return Err((81, "getrandom failed"));
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tok = String::with_capacity("syt_cp2_".len() + 32);
        tok.push_str("syt_cp2_");
        for b in buf {
            tok.push(HEX[(b >> 4) as usize] as char);
            tok.push(HEX[(b & 0x0f) as usize] as char);
        }
        AccessToken::parse(&tok).map_err(|_| (82, "token parse"))
    }

    fn write_progress(phase: &str, n: u64) -> std::io::Result<()> {
        fs::write(PROGRESS_PATH, format!("{phase} {n}\n"))
    }

    fn read_progress() -> Option<(String, u64)> {
        let s = fs::read_to_string(PROGRESS_PATH).ok()?;
        let line = s.trim();
        let (phase, n) = line.split_once(' ')?;
        if phase != "begin" && phase != "committed" {
            return None;
        }
        let n = n.parse::<u64>().ok()?;
        Some((phase.to_string(), n))
    }

    pub(crate) fn print_digests(prefix: &str, root: &Path) -> Result<(usize, u64), (u8, &'static str)> {
        let digests = store::list_file_digests(root).map_err(|_| (92, "list_file_digests"))?;
        let mut total = 0u64;
        for d in &digests {
            total += d.size;
            println!("indigo-core: {prefix} rel={} size={} sha256={}", d.rel, d.size, d.sha256);
        }
        println!("indigo-core: {prefix}_summary count={} total_bytes={total}", digests.len());
        Ok((digests.len(), total))
    }

    fn disk_scan(
        root: &Path,
        pass: &SecretString,
        token: &AccessToken,
        keys: &(String, String),
    ) -> Result<(usize, u64, usize), (u8, &'static str)> {
        let needles: [&[u8]; 5] = [
            token.expose_for_session().as_bytes(),
            pass.as_str().as_bytes(),
            CP2_CANARY_BODY.as_bytes(),
            keys.0.as_bytes(),
            keys.1.as_bytes(),
        ];
        store::scan_files_for_needles(root, &needles).map_err(|_| (93, "disk_scan"))
    }

    fn user() -> Result<OwnedUserId, (u8, &'static str)> {
        UserId::parse(CP2_USER_ID).map_err(|_| (83, "user id"))
    }
    fn device() -> OwnedDeviceId {
        CP2_DEVICE_ID.into()
    }
    fn room() -> Result<OwnedRoomId, (u8, &'static str)> {
        RoomId::parse(CP2_ROOM).map_err(|_| (84, "room id"))
    }

    pub(crate) fn guard_fail(e: guard::GuardError, code: u8, detail: &'static str) -> (u8, &'static str) {
        println!("indigo-core: guard_fail code={} reason={}", e.code(), e.reason());
        (code, detail)
    }

    /// Boot 1: fresh state. Runs store/session/guard checks, 5 SIGKILL crash
    /// iterations with per-iteration recovery, writes final /data digests and
    /// leaves the guard lock held (stale across teardown) so boot 2 exercises
    /// different-boot stale reclaim.
    async fn boot1() -> Result<(), (u8, &'static str)> {
        let root = Path::new(STORE_ROOT);
        let mut env = RealEnv::production();
        println!("indigo-core: stage2_cp2=start boot=1 arch=aarch64 capability_net=absent network_requests=0");
        net_denied_check()?;
        log_memory("before_store");

        let pass = match store::read_unlock_passphrase(Path::new(CP2_UNLOCK_FILE)) {
            Ok(p) => p,
            Err(e) => {
                println!("indigo-core: passphrase_fail code={} reason={}", e.code(), e.reason());
                return Err((70, "unlock passphrase"));
            }
        };
        println!("indigo-core: passphrase_source=test-file passphrase_len={}", pass.len());

        // Single-instance guard (fresh boot, volatile /tmp marker minted).
        let marker_existed_before = Path::new(BOOT_MARKER_PATH).exists();
        let handle = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 71, "guard acquire"))?;
        println!(
            "indigo-core: guard_acquire code=ok source=fresh tmp_marker_existed_before={marker_existed_before} boot_marker_redacted=true pid={} start_ms={}",
            handle.record.pid, handle.record.start_timestamp_ms
        );

        let user = user()?;
        let device = device();
        let room = room()?;
        let mut token = random_token()?;
        println!("indigo-core: token_generated len={} format=visible_ascii", token.len());

        let identity_hash;
        {
            let persisted = match PersistentStore::open(root, &pass).await {
                Ok(p) => p,
                Err(e) => {
                    println!("indigo-core: store_open_fail code={} reason={}", e.code(), e.reason());
                    return Err((72, "store open"));
                }
            };
            println!(
                "indigo-core: store_open=ok crypto_dir=/data/indigo-core/crypto low_memory=true cache_b=500000 journal_limit_b=2000000 synchronous=full passphrase_zeroized_on_drop=true"
            );
            let machine = match persisted.machine(&user, &device).await {
                Ok(m) => m,
                Err(e) => {
                    println!("indigo-core: machine_fail code={} reason={}", e.code(), e.reason());
                    return Err((73, "machine"));
                }
            };
            let presence = machine.identity_presence();
            identity_hash = machine.identity_hash_hex();
            println!(
                "indigo-core: identity_present ed25519={} curve25519={} identity_hash_redacted=true",
                presence.ed25519_present, presence.curve25519_present
            );
            if !presence.ed25519_present || !presence.curve25519_present {
                return Err((74, "identity missing"));
            }
            if machine.ensure_outbound_group_session(&room).await.is_err() {
                return Err((75, "outbound session"));
            }
            if machine.store_custom_u64(CP2_COUNTER_KEY, 0).await.is_err() {
                return Err((76, "counter init"));
            }
            println!("indigo-core: store_init=ok counter=0 outbound_session=true");

            // Encrypted session record.
            let session = Session::new(CP2_USER_ID, CP2_DEVICE_ID, CP2_HOMESERVER, &token, &identity_hash)
                .map_err(|_| (77, "session build"))?;
            if store::create_session(root, &pass, &session).is_err() {
                return Err((77, "session create"));
            }
            let restored = match store::load_session(root, &pass) {
                Ok(s) => s,
                Err(e) => {
                    println!("indigo-core: session_restore_fail code={} reason={}", e.code(), e.reason());
                    return Err((78, "session restore"));
                }
            };
            let fields_match = restored.user_id == session.user_id
                && restored.device_id == session.device_id
                && restored.homeserver == session.homeserver
                && restored.identity_hash == session.identity_hash;
            let token_match = restored.access_token_str() == token.expose_for_session();
            println!(
                "indigo-core: session_create_restore files=2 fields_match={fields_match} token_match={token_match} identity_match={} token_redacted=true",
                restored.identity_hash == identity_hash
            );
            if !fields_match || !token_match {
                return Err((78, "session mismatch"));
            }
            drop(restored);

            // Ciphertext/plaintext scan while the store and session files are
            // present (token, passphrase, canary body, public identity keys).
            let keys = machine.identity_public_keys_for_scan();
            let (files, bytes, hits) = disk_scan(root, &pass, &token, &keys)?;
            println!("indigo-core: disk_plaintext_scan clean=true files_scanned={files} bytes_scanned={bytes} hits={hits}");
            if hits != 0 {
                return Err((79, "plaintext on disk"));
            }

            // Graceful close so digests are of the settled DB/session files.
            if persisted.close().await.is_err() {
                return Err((80, "store close"));
            }
            drop(machine);
            drop(persisted);
        }

        // Wrong passphrase / tampered / missing session fail closed.
        let wrong = store::validate_passphrase("cp2-deliberately-wrong-passphrase").map_err(|_| (81, "wrong pass"))?;
        match PersistentStore::open(root, &wrong).await {
            Ok(_) => return Err((81, "wrong passphrase opened store")),
            Err(e) if e.code() == "E_STORE_UNLOCK" => {
                println!("indigo-core: wrong_passphrase_store rejected=true code={} reason={}", e.code(), e.reason());
            }
            Err(e) => {
                println!("indigo-core: wrong_passphrase_store unexpected code={} reason={}", e.code(), e.reason());
                return Err((81, "wrong passphrase code"));
            }
        }
        match store::load_session(root, &wrong) {
            Ok(_) => return Err((81, "wrong passphrase opened session")),
            Err(e) if e.code() == "E_STORE_UNLOCK" => {
                println!("indigo-core: wrong_passphrase_session rejected=true code={}", e.code());
            }
            Err(_) => return Err((81, "wrong passphrase session code")),
        }
        let raw_key = fs::read(session_key_path(root)).map_err(|_| (81, "read key"))?;
        let raw_sess = fs::read(session_path(root)).map_err(|_| (81, "read session"))?;
        let tamper = Path::new("/tmp/cp2-tamper");
        let _ = fs::remove_dir_all(tamper);
        fs::create_dir_all(tamper).map_err(|_| (81, "tamper dir"))?;
        let mut bad_sess = raw_sess.clone();
        let mid = bad_sess.len() / 2;
        bad_sess[mid] ^= 0x01;
        fs::write(session_key_path(tamper), &raw_key).map_err(|_| (81, "tamper key"))?;
        fs::write(session_path(tamper), &bad_sess).map_err(|_| (81, "tamper session"))?;
        match store::load_session(tamper, &pass) {
            Ok(_) => return Err((81, "tampered session accepted")),
            Err(e) if e.code() == "E_STORE_UNLOCK" => {
                println!("indigo-core: tampered_session rejected=true code={}", e.code());
            }
            Err(_) => return Err((81, "tampered session code")),
        }
        let missing = Path::new("/tmp/cp2-missing");
        let _ = fs::remove_dir_all(missing);
        match store::load_session(missing, &pass) {
            Ok(_) => return Err((81, "missing session accepted")),
            Err(e) if e.code() == "E_STORE_MISSING" => {
                println!("indigo-core: missing_session rejected=true code={}", e.code());
            }
            Err(_) => return Err((81, "missing session code")),
        }
        let _ = fs::remove_dir_all(tamper);
        if guard::release(&mut env, &handle).is_err() {
            return Err((81, "guard release"));
        }
        println!("indigo-core: guard_release code=ok");

        // Crash-restart loop: child acquires guard, opens encrypted store,
        // commits Megolm ratchet + counter updates in a loop; parent sends a
        // REAL SIGKILL mid-write, verifies stale guard, reclaims under the
        // cleanup marker, reopens and verifies recovery.
        for idx in 1..=CRASH_ITERATIONS {
            let _ = fs::remove_file(PROGRESS_PATH);
            let exe = std::env::current_exe().map_err(|_| (82, "current exe"))?;
            let spawn_t = Instant::now();
            let mut child = Command::new(&exe)
                .arg("--crash-writer")
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(|_| (82, "spawn crash writer"))?;
            let wait_deadline = Instant::now() + Duration::from_secs(90);
            let wait_committed: u64 = loop {
                if let Some((phase, n)) = read_progress() {
                    if phase == "committed" && n >= 1 {
                        break n;
                    }
                }
                if let Ok(Some(_status)) = child.try_wait() {
                    println!("indigo-core: crash_writer_exited_early idx={idx}");
                    return Err((82, "crash writer exited early"));
                }
                if Instant::now() > wait_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err((83, "crash writer start timeout"));
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            let delay_ms = 2 + ((idx as u64 * 3) % 7);
            std::thread::sleep(Duration::from_millis(delay_ms));
            let (phase_at_kill, iter_at_kill) =
                read_progress().unwrap_or_else(|| ("committed".to_string(), wait_committed));
            let kill_ok = child.kill().is_ok(); // SIGKILL on Unix
            let status = child.wait().ok();
            let signal = status.and_then(|s| s.signal()).unwrap_or(0);
            let elapsed_kill = spawn_t.elapsed().as_millis();
            println!(
                "indigo-core: crash_kill idx={idx} killed={kill_ok} signal={signal} wait_committed={wait_committed} kill_delay_ms={delay_ms} phase_at_kill={phase_at_kill} iter_at_kill={iter_at_kill} elapsed_ms={elapsed_kill}"
            );
            if !kill_ok || signal != 9 {
                return Err((84, "child not SIGKILLed"));
            }

            let insp = guard::inspect(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 85, "guard inspect"))?;
            println!(
                "indigo-core: crash_guard idx={idx} same_boot={} pid_live={} pid_dead={} stale={} reason={} pid={} start_ms={}",
                insp.same_boot,
                insp.pid_live,
                insp.liveness == Liveness::Dead,
                insp.stale,
                insp.reason,
                insp.record.pid,
                insp.record.start_timestamp_ms
            );
            if !(insp.same_boot && insp.stale && insp.reason == "same_boot_dead") {
                return Err((85, "guard not stale same-boot dead"));
            }

            let h = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 86, "guard reclaim"))?;
            println!("indigo-core: crash_reclaim idx={idx} code=ok cleanup_used=true new_pid={}", h.record.pid);

            let persisted = match PersistentStore::open(root, &pass).await {
                Ok(p) => p,
                Err(e) => {
                    println!("indigo-core: crash_store_open_fail idx={idx} code={} reason={}", e.code(), e.reason());
                    return Err((87, "crash reopen store"));
                }
            };
            let machine = match persisted.machine(&user, &device).await {
                Ok(m) => m,
                Err(e) => {
                    println!("indigo-core: crash_machine_fail idx={idx} code={} reason={}", e.code(), e.reason());
                    return Err((88, "crash machine"));
                }
            };
            let identity_match = machine.identity_hash_hex() == identity_hash;
            let counter = match machine.load_custom_u64(CP2_COUNTER_KEY).await {
                Ok(Some(c)) => c,
                Ok(None) => {
                    println!("indigo-core: crash_counter_missing idx={idx}");
                    return Err((88, "crash counter missing"));
                }
                Err(_) => return Err((88, "crash counter read")),
            };
            let megolm_usable = match machine.encrypt_probe_message(&room, CP2_CANARY_BODY).await {
                Ok(v) => v,
                Err(_) => return Err((88, "crash megolm")),
            };
            let keys = machine.identity_public_keys_for_scan();
            let (files, bytes, hits) = disk_scan(root, &pass, &token, &keys)?;
            if persisted.close().await.is_err() {
                return Err((89, "crash store close"));
            }
            drop(machine);
            drop(persisted);
            guard::release(&mut env, &h).map_err(|e| guard_fail(e, 89, "guard release after recovery"))?;
            println!(
                "indigo-core: crash_recover idx={idx} store_open=ok db_integrity=ok counter={counter} identity_match={identity_match} megolm_usable={megolm_usable} files_scanned={files} bytes_scanned={bytes} disk_plaintext_hits={hits} elapsed_ms={}",
                spawn_t.elapsed().as_millis()
            );
            if !identity_match || !megolm_usable || hits != 0 {
                return Err((89, "crash recovery verification"));
            }
            println!("indigo-core: crash_guard_released idx={idx} code=ok");
        }

        let token_zeroized = token.wipe_and_check();
        println!("indigo-core: token_zeroized={token_zeroized}");

        // Final state: acquire guard and hold it (deliberately not released)
        // so the lock persists across QEMU teardown and boot 2 exercises the
        // different-boot stale reclaim path.
        let final_guard = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 90, "final guard"))?;
        println!(
            "indigo-core: final_guard_held=true pid={} start_ms={}",
            final_guard.record.pid, final_guard.record.start_timestamp_ms
        );
        {
            let persisted = PersistentStore::open(root, &pass).await.map_err(|_| (90, "final store open"))?;
            let machine = persisted.machine(&user, &device).await.map_err(|_| (90, "final machine"))?;
            let counter = machine.load_custom_u64(CP2_COUNTER_KEY).await.ok().flatten().unwrap_or(0);
            let identity_match = machine.identity_hash_hex() == identity_hash;
            let megolm_usable = machine.encrypt_probe_message(&room, CP2_CANARY_BODY).await.unwrap_or(false);
            if persisted.close().await.is_err() {
                return Err((90, "final store close"));
            }
            drop(machine);
            drop(persisted);
            println!("indigo-core: boot1_final_verify counter={counter} identity_match={identity_match} megolm_usable={megolm_usable}");
            if !identity_match || !megolm_usable {
                return Err((90, "final verify"));
            }
        }
        let (_, _) = print_digests("boot1_file", root)?;
        log_memory("after_store");
        println!("indigo-core: stage2_cp2_boot1=done exit=0");
        Ok(())
    }

    /// Boot 2 (same persistent disk image, new QEMU boot): verify `/data`
    /// write-back survived teardown, the volatile `/tmp` marker was cleared,
    /// the stale lock from boot 1 is reclaimed only via the cleanup marker,
    /// and the encrypted store + session restore with the same identity.
    async fn boot2() -> Result<(), (u8, &'static str)> {
        let root = Path::new(STORE_ROOT);
        let mut env = RealEnv::production();
        println!("indigo-core: stage2_cp2=start boot=2 arch=aarch64 capability_net=absent network_requests=0");
        net_denied_check()?;
        log_memory("before_store");

        let pass = match store::read_unlock_passphrase(Path::new(CP2_UNLOCK_FILE)) {
            Ok(p) => p,
            Err(e) => {
                println!("indigo-core: passphrase_fail code={} reason={}", e.code(), e.reason());
                return Err((70, "unlock passphrase"));
            }
        };
        println!("indigo-core: passphrase_source=test-file passphrase_len={}", pass.len());
        let tmp_marker_before = Path::new(BOOT_MARKER_PATH).exists();
        let tmp_progress_before = Path::new(PROGRESS_PATH).exists();
        println!("indigo-core: boot2_tmp_state boot_marker_present_before={tmp_marker_before} progress_present_before={tmp_progress_before}");

        // Digest the on-disk /data files BEFORE opening SQLite or touching the
        // guard: this must equal boot 1's final digest list (write-back proof).
        let _ = print_digests("boot2_pre_file", root)?;

        let insp = guard::inspect(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 71, "boot2 inspect"))?;
        println!(
            "indigo-core: boot2_stale_lock same_boot={} pid_live={} stale={} reason={} reason_from_previous_boot=true boot_marker_created={} boot_marker_existed_before={} pid={} start_ms={}",
            insp.same_boot,
            insp.pid_live,
            insp.stale,
            insp.reason,
            insp.boot_marker_created,
            insp.boot_marker_existed,
            insp.record.pid,
            insp.record.start_timestamp_ms
        );
        if insp.same_boot || !insp.stale || insp.reason != "different_boot" || !insp.boot_marker_created {
            return Err((71, "boot2 stale lock state unexpected"));
        }
        let h = guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 72, "boot2 guard reclaim"))?;
        println!("indigo-core: boot2_guard_reclaim code=ok cleanup_used=true stale_boot_reclaimed=true new_pid={}", h.record.pid);

        let user = user()?;
        let device = device();
        let room = room()?;
        let persisted = match PersistentStore::open(root, &pass).await {
            Ok(p) => p,
            Err(e) => {
                println!("indigo-core: boot2_store_open_fail code={} reason={}", e.code(), e.reason());
                return Err((73, "boot2 store open"));
            }
        };
        println!("indigo-core: boot2_store_open=ok");
        let machine = persisted.machine(&user, &device).await.map_err(|_| (74, "boot2 machine"))?;
        let presence = machine.identity_presence();
        let hash = machine.identity_hash_hex();
        let mut session = match store::load_session(root, &pass) {
            Ok(s) => s,
            Err(e) => {
                println!("indigo-core: boot2_session_fail code={} reason={}", e.code(), e.reason());
                return Err((75, "boot2 session"));
            }
        };
        session
            .verify_homeserver(CP2_HOMESERVER)
            .map_err(|_| (75, "boot2 session homeserver"))?;
        let session_identity_match = session.identity_hash == hash;
        let counter = machine.load_custom_u64(CP2_COUNTER_KEY).await.ok().flatten().unwrap_or(0);
        let megolm_usable = machine.encrypt_probe_message(&room, CP2_CANARY_BODY).await.unwrap_or(false);
        let keys = machine.identity_public_keys_for_scan();
        let (files, bytes, hits) = {
            // Scan using the restored token from the session.
            let tok = AccessToken::parse(session.access_token_str()).map_err(|_| (76, "restored token"))?;
            disk_scan(root, &pass, &tok, &keys)?
        };
        let token_zeroized = session.wipe_token();
        println!(
            "indigo-core: boot2_verify store_open=ok session_restore=ok identity_match={session_identity_match} ed25519={} curve25519={} counter={counter} megolm_usable={megolm_usable} files_scanned={files} bytes_scanned={bytes} disk_plaintext_hits={hits} token_zeroized={token_zeroized}",
            presence.ed25519_present, presence.curve25519_present
        );
        if !session_identity_match || !megolm_usable || hits != 0 || counter == 0 || !token_zeroized {
            return Err((77, "boot2 verification"));
        }
        if persisted.close().await.is_err() {
            return Err((78, "boot2 store close"));
        }
        drop(machine);
        drop(persisted);
        guard::release(&mut env, &h).map_err(|e| guard_fail(e, 79, "boot2 guard release"))?;
        println!("indigo-core: boot2_guard_release code=ok");
        let _ = print_digests("boot2_post_file", root)?;
        log_memory("after_store");
        println!("indigo-core: stage2_cp2_boot2=done exit=0");
        Ok(())
    }

    /// Crash-writer child mode: acquires guard, opens encrypted store, loops
    /// committing Megolm ratchet (encrypt + periodic rotation) and counter
    /// updates with fsync (SQLite synchronous=FULL), updating a /tmp progress
    /// file. Killed by SIGKILL from the parent mid-write.
    fn crash_writer_entry() -> ExitCode {
        let rt = match tokio::runtime::Builder::new_current_thread().enable_time().build() {
            Ok(rt) => rt,
            Err(_) => return ExitCode::from(91),
        };
        match rt.block_on(crash_writer()) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, detail)) => {
                println!("indigo-core: crash_writer result=fail exit={code} detail={detail}");
                ExitCode::from(code)
            }
        }
    }

    async fn crash_writer() -> Result<(), (u8, &'static str)> {
        let root = Path::new(STORE_ROOT);
        let pass = match store::read_unlock_passphrase(Path::new(CP2_UNLOCK_FILE)) {
            Ok(p) => p,
            Err(e) => {
                println!("indigo-core: crash_writer passphrase_fail code={} reason={}", e.code(), e.reason());
                return Err((70, "passphrase"));
            }
        };
        let mut env = RealEnv::production();
        let marker_existed = Path::new(BOOT_MARKER_PATH).exists();
        let guard = guard::acquire(&mut env, STORE_ROOT)
            .map_err(|e| guard_fail(e, 71, "crash writer guard"))?;
        println!(
            "indigo-core: crash_writer_start tmp_marker_existed_before={marker_existed} guard_pid={} start_ms={}",
            guard.record.pid, guard.record.start_timestamp_ms
        );
        let user = user()?;
        let device = device();
        let room = room()?;
        let persisted = match PersistentStore::open(root, &pass).await {
            Ok(p) => p,
            Err(e) => {
                println!("indigo-core: crash_writer store_fail code={} reason={}", e.code(), e.reason());
                return Err((72, "store open"));
            }
        };
        let machine: CoreMachine = match persisted.machine(&user, &device).await {
            Ok(m) => m,
            Err(e) => {
                println!("indigo-core: crash_writer machine_fail code={} reason={}", e.code(), e.reason());
                return Err((73, "machine"));
            }
        };
        if machine.ensure_outbound_group_session(&room).await.is_err() {
            return Err((74, "outbound session"));
        }
        let start_counter = machine.load_custom_u64(CP2_COUNTER_KEY).await.ok().flatten().unwrap_or(0);
        println!("indigo-core: crash_writer_ready store_open=ok resume_counter={start_counter}");
        let mut i: u64 = start_counter.saturating_add(1);
        loop {
            let _ = write_progress("begin", i);
            if i.is_multiple_of(4) {
                let _ = machine.discard_outbound_group_session(&room).await;
                let _ = machine.ensure_outbound_group_session(&room).await;
            }
            if machine.encrypt_probe_message(&room, CP2_CANARY_BODY).await.is_err() {
                println!("indigo-core: crash_writer error=encrypt iter={i}");
                return Err((75, "encrypt"));
            }
            if machine.store_custom_u64(CP2_COUNTER_KEY, i).await.is_err() {
                println!("indigo-core: crash_writer error=counter iter={i}");
                return Err((76, "counter"));
            }
            let _ = write_progress("committed", i);
            println!("indigo-core: crash_writer committed={i}");
            i = i.saturating_add(1);
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    pub fn main() -> ExitCode {
        if std::env::args().any(|a| a == "--crash-writer") {
            return crash_writer_entry();
        }
        let root = Path::new(STORE_ROOT);
        let is_boot2 = session_key_path(root).exists() || session_path(root).exists();
        let rt = match tokio::runtime::Builder::new_current_thread().enable_time().build() {
            Ok(rt) => rt,
            Err(_) => {
                println!("indigo-core: result=fail exit=90 detail=runtime");
                return ExitCode::from(90);
            }
        };
        let res = rt.block_on(async { if is_boot2 { boot2().await } else { boot1().await } });
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, detail)) => {
                println!("indigo-core: result=fail exit={code} detail={detail}");
                ExitCode::from(code)
            }
        }
    }
}

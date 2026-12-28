//! Stage 3 end-to-end QEMU journey app (`e2e-proof` feature, test-only).
//!
//! This single Home-launched app (`indigo-core`) is the complete user journey
//! on the VioletOS AArch64 emulator: minimal framebuffer UI + crypto-core +
//! capability-scoped IPC to `indigo-net`.
//!
//! Boot 1 (fresh `/data`): renders the empty transcript state (rows 0..31
//! never written), runs the `Cap::Net` denial probes, waits for the status-bar
//! tap to create a session (login over TLS 1.3, encrypted store + session +
//! session-epoch), uploads device keys, initial encrypted-room sync, and then
//! sends messages typed on the on-screen keypad through the encrypted outbox
//! (`m.room.encrypted` PUT over TLS 1.3) and persists the transcript in the
//! encrypted crypto store. Screen-off lock and unlock preserve the draft.
//!
//! Every later boot restores the encrypted session (anti-rollback epoch check
//! + older `session.enc` swap rejected as `session_rollback`), loads the
//! persisted transcript and renders the identical deterministic frame hash;
//! the final status-bar tap performs a graceful shutdown (store close, fsync,
//! plaintext scan, guard release) and exits 0.
//!
//! No secrets or message plaintext are logged: only counts, static codes,
//! frame hashes and a transcript-order SHA-256.
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use indigo_core::auth::{AccessToken, AuthorizedRequest, RequestAuth};
use indigo_core::guard::{self, GuardHandle, RealEnv};
use indigo_core::ipc_http;
use indigo_core::login::{self, LOGIN_PATH};
use indigo_core::machine::{CoreMachine, MachineError};
use indigo_core::outbox::{OutboundQueue, QueueCaps, SendOutcome};
use indigo_core::protocol;
use indigo_core::secret::SecretString;
use indigo_core::store::{self, PersistentStore, Session, STORE_ROOT};
use indigo_core::sync;
use indigo_core::transcript;
use indigo_ui::fb::{self, RawEvent, Screen};
use indigo_ui::input::{
    UiEvent, UiState, FOCUS_GAINED, FOCUS_LOST, LIFECYCLE, LIFECYCLE_QUIT, TEXT, TOUCH_DOWN,
};
use indigo_ui::render::{frame_hash, render};
use indigo_ui::theme::Theme;
use indigo_view_model::{Line, LineKind, Status, ViewModel};
use ruma::{OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, UserId};
use sha2::{Digest, Sha256};

use crate::stage2_cp4::{
    connect_ipc, disk_scan_cp4, guard_fail, load_test_config, net_denied_check, send_http,
    url_encode,
};

const SYNC_PATH: &str = "/_matrix/client/v3/sync";
const KEYS_UPLOAD_PATH: &str = "/_matrix/client/v3/keys/upload";
const NEXT_BATCH_KEY: &str = "indigo.e2e.next_batch";
const TRANSCRIPT_KEY: &str = "indigo.e2e.transcript";
const BOOT_COUNT_KEY: &str = "indigo.e2e.boots";
const E2E_SYNC_FILTER: &str = sync::STAGE3_SYNC_FILTER_JSON;
const POLL_TIMEOUT_MS: i32 = 33;

fn transcript_digest(lines: &[Line]) -> String {
    let mut h = Sha256::new();
    for line in lines {
        let kind = match line.kind {
            LineKind::Incoming => b"in".as_slice(),
            LineKind::Outgoing => b"out".as_slice(),
            LineKind::System => b"sys".as_slice(),
        };
        h.update(kind);
        h.update(b"|");
        h.update(line.text.as_bytes());
        h.update(b"\n");
    }
    let mut out = String::with_capacity(64);
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sync_path_initial_filtered() -> String {
    format!(
        "{SYNC_PATH}?timeout=0&filter={}",
        url_encode(E2E_SYNC_FILTER)
    )
}

fn sync_path_since_filtered(since: &str) -> Result<String, sync::SyncError> {
    sync::sync_path_since_filtered(since, E2E_SYNC_FILTER)
}

/// Wall-clock epoch milliseconds: outbox timestamps and age/retry caps stay
/// comparable across restarts (unlike process uptime).
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(1)
        .max(1)
}

struct E2eNet {
    reader: File,
    writer: File,
    reasm: protocol::Reassembler,
    seq: protocol::SendSeq,
    next_id: u32,
}

impl E2eNet {
    fn open() -> Result<Self, (u8, &'static str)> {
        let file = connect_ipc()?;
        let reader = file.try_clone().map_err(|_| (61, "ipc clone"))?;
        Ok(E2eNet {
            reader,
            writer: file,
            reasm: protocol::Reassembler::new(),
            seq: protocol::SendSeq::new(),
            next_id: 1,
        })
    }

    fn send(
        &mut self,
        method: u8,
        path: &str,
        auth: Option<&AccessToken>,
        body: &[u8],
    ) -> Result<ipc_http::HttpReply, (u8, &'static str)> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(2);
        send_http(
            &mut self.reader,
            &mut self.writer,
            &mut self.reasm,
            &mut self.seq,
            id,
            method,
            path,
            auth,
            body,
        )
    }

    fn stop(&mut self) {
        let _ = protocol::write_message(
            &mut self.writer,
            &mut self.seq,
            protocol::MSG_SYNC_STOP,
            0,
            &[],
        );
    }
}

struct SendReport {
    status: u16,
    event_ack: bool,
    hides_plaintext: bool,
    outbox_removed: bool,
    sync_status: u16,
    timeline_events: usize,
    encrypted_events: usize,
}

/// Map crypto/trust errors before enqueueing into static send failure codes.
fn send_machine_error(err: MachineError) -> &'static str {
    match err {
        MachineError::RoomKeySharing(
            "unverified_recipients"
            | "no_trusted_recipients"
            | "verified_user_unsigned_device"
            | "verified_user_identity_changed"
            | "cross_signing_not_setup"
            | "sending_from_unverified_device",
        ) => "E_SEND_UNVERIFIED",
        MachineError::RoomKeySharing(_) => "E_SEND_OUTBOUND_SESSION",
        MachineError::Crypto(_) => "E_SEND_ENCRYPT",
        MachineError::Store(_) => "E_SEND_STORE",
        MachineError::Serialization(_) => "E_SEND_SERIALIZE",
        MachineError::Shape(_) | MachineError::Auth(_) => "E_SEND_REQUEST",
        _ => "E_SEND_CRYPTO",
    }
}

struct CoreState {
    cfg: login::TestConfig,
    net: E2eNet,
    pass: SecretString,
    persisted: PersistentStore,
    machine: CoreMachine,
    session: Session,
    guard: GuardHandle,
    outbox: OutboundQueue,
}

impl CoreState {
    fn fail_outbox(&mut self, queue_id: u64, code: &'static str) -> &'static str {
        let _ = self.outbox.mark_failed(queue_id, code);
        code
    }

    async fn send_message(&mut self, text: &str) -> Result<SendReport, &'static str> {
        let room = RoomId::parse(&self.cfg.room_id).map_err(|_| "E_SEND_ROOM")?;
        if let Some(since) = self
            .machine
            .load_custom_string(NEXT_BATCH_KEY)
            .await
            .ok()
            .flatten()
        {
            sync_path_since_filtered(&since).map_err(|_| "E_SEND_SYNC_PATH")?;
        }
        // Ensure the outbound Megolm session exists / is usable before
        // encrypting: matrix-sdk-crypto's encrypt asserts the session has not
        // expired (the guest wall clock may not be SNTP-synced yet on resume),
        // and share_room_key rotates an expired session safely.
        self.machine
            .ensure_outbound_group_session(&room)
            .await
            .map_err(send_machine_error)?;
        let (content, hides_plaintext) = self
            .machine
            .encrypt_room_content(&room, text)
            .await
            .map_err(send_machine_error)?;
        let now = now_ms();
        let record = self
            .outbox
            .enqueue_new(&self.cfg.room_id, "m.room.encrypted", content.clone(), now)
            .map_err(|e| e.code())?;
        let inflight = match self.outbox.mark_in_flight(record.queue_id, now) {
            Ok(inflight) => inflight,
            Err(e) => {
                let _ = self
                    .outbox
                    .mark_failed(record.queue_id, "E_SEND_OUTBOX_STATE");
                return Err(e.code());
            }
        };
        let body = match serde_json::to_vec(&content) {
            Ok(body) => body,
            Err(_) => return Err(self.fail_outbox(record.queue_id, "E_SEND_SERIALIZE")),
        };
        let path = format!(
            "/_matrix/client/v3/rooms/{}/send/m.room.encrypted/{}",
            self.cfg.room_id, inflight.txn_id
        );
        let token = match AccessToken::parse(self.session.access_token_str()) {
            Ok(token) => token,
            Err(_) => return Err(self.fail_outbox(record.queue_id, "E_SEND_TOKEN")),
        };
        let request = match AuthorizedRequest::build(
            protocol::METHOD_PUT,
            path,
            RequestAuth::Bearer(&token),
            body,
        ) {
            Ok(request) => request,
            Err(_) => return Err(self.fail_outbox(record.queue_id, "E_SEND_REQUEST")),
        };
        let mut reply = match self.net.send(
            protocol::METHOD_PUT,
            request.path(),
            Some(&token),
            request.body(),
        ) {
            Ok(reply) => reply,
            Err(_) => return Err(self.fail_outbox(record.queue_id, "E_SEND_IPC")),
        };
        let status = reply.status;
        let event_ack = std::str::from_utf8(reply.body())
            .map(|s| s.contains("\"event_id\""))
            .unwrap_or(false);
        let _ = reply.wipe_and_check();
        let outcome = match self.outbox.apply_send_outcome(
            record.queue_id,
            now.saturating_add(1),
            Some(status),
            None,
            0,
        ) {
            Ok(outcome) => outcome,
            Err(_) => {
                return Err(self.fail_outbox(record.queue_id, "E_SEND_OUTBOX_OUTCOME"));
            }
        };
        let outbox_removed = match outcome {
            SendOutcome::Sent { .. } => true,
            SendOutcome::RetryScheduled { .. } => return Err("E_SEND_RETRY_SCHEDULED"),
            SendOutcome::AuthBlocked { .. } => return Err("E_SEND_AUTH_REQUIRED"),
            SendOutcome::TerminalFailed { reason, .. } => return Err(reason),
        };

        let mut sync_status = 0u16;
        let mut timeline_events = 0usize;
        let mut encrypted_events = 0usize;
        if (200..=299).contains(&status) {
            if let Ok(Some(since)) = self.machine.load_custom_string(NEXT_BATCH_KEY).await {
                let path = sync_path_since_filtered(&since).map_err(|_| "E_SEND_SYNC_PATH")?;
                if let Ok(mut reply) = self
                    .net
                    .send(protocol::METHOD_GET, &path, Some(&token), &[])
                {
                    sync_status = reply.status;
                    if reply.status == 200 {
                        let mut buf = reply.body().to_vec();
                        if let Ok(parsed) = sync::parse_sync_response(&mut buf) {
                            timeline_events = parsed.timeline_events_total;
                            encrypted_events = parsed.encrypted_timeline.len();
                            if self.machine.process_sync(&parsed).await.is_ok() {
                                let _ = self
                                    .machine
                                    .store_custom_string(NEXT_BATCH_KEY, &parsed.next_batch)
                                    .await;
                            }
                        }
                    }
                    let _ = reply.wipe_and_check();
                }
            }
        }
        Ok(SendReport {
            status,
            event_ack,
            hides_plaintext,
            outbox_removed,
            sync_status,
            timeline_events,
            encrypted_events,
        })
    }

    fn log_session_files(&self) {
        let root = Path::new(STORE_ROOT);
        if let Ok(digests) = store::list_file_digests(root) {
            for d in digests {
                if matches!(
                    d.rel.as_str(),
                    "session.enc" | "session-key.enc" | "session-epoch"
                ) {
                    println!(
                        "indigo-e2e: session_file rel={} size={} sha256={}",
                        d.rel, d.size, d.sha256
                    );
                }
            }
        }
    }
}

struct App {
    screen: Screen,
    events: File,
    theme: Theme,
    ui: UiState,
    cfg: Option<login::TestConfig>,
    core: Option<CoreState>,
    fresh: bool,
    session_creating: bool,
    done: bool,
}

impl App {
    fn log_frame(&mut self, phase: &str) -> u64 {
        let frame = render(&self.ui.vm, &self.theme);
        let hash = frame_hash(&frame);
        let band_zero = frame.band_is_zero();
        if self.screen.present(&frame).is_err() {
            println!("indigo-e2e: present_failed phase={phase}");
        }
        let digest = transcript_digest(&self.ui.vm.transcript);
        println!(
            "indigo-e2e: frame phase={phase} frame_hash={hash:016x} band_zero={band_zero} status={} transcript_lines={} transcript_hash={digest} draft_len={} cursor={} sent={}",
            self.ui.vm.status.label().to_ascii_lowercase(),
            self.ui.vm.transcript.len(),
            self.ui.vm.draft.chars().count(),
            self.ui.vm.clamped_cursor(),
            self.ui.sent_count,
        );
        hash
    }

    async fn create_session(&mut self) -> Result<(), (u8, &'static str)> {
        println!("indigo-e2e: session_create_start");
        self.session_creating = true;
        self.ui.vm.status = Status::Connecting;
        self.log_frame("connecting");
        let cfg = self.cfg.take().ok_or((70, "test config"))?;
        let mut net = E2eNet::open()?;

        let pass_secret = cfg.password_secret().map_err(|_| (71, "password secret"))?;
        let login_body =
            login::build_login_body(&cfg.username, &pass_secret).map_err(|_| (71, "login body"))?;
        let reply = net.send(
            protocol::METHOD_POST,
            LOGIN_PATH,
            None,
            login_body.as_slice(),
        );
        let mut reply = match reply {
            Ok(r) => r,
            Err(_) => {
                // TLS rejected (e.g. untrusted CA) or transport error: fail
                // cleanly, keep the app alive with an Error state, no panic.
                println!(
                    "indigo-e2e: session_create_failed stage=login rejected=true no_panic=true"
                );
                self.ui.vm.status = Status::Error;
                self.ui.vm.banner = Some("Connection rejected".to_string());
                self.cfg = Some(cfg);
                self.log_frame("login_failed");
                self.session_creating = false;
                return Ok(());
            }
        };
        if reply.status != 200 {
            println!("indigo-e2e: session_create_failed stage=login status={} rejected=true no_panic=true", reply.status);
            self.ui.vm.status = Status::Error;
            self.ui.vm.banner = Some("Login failed".to_string());
            self.cfg = Some(cfg);
            self.log_frame("login_failed");
            self.session_creating = false;
            return Ok(());
        }
        let login_ok =
            login::parse_login_response(&mut reply.body).map_err(|_| (75, "login parse"))?;
        let zeroized = reply.body.iter().all(|&b| b == 0);
        println!(
            "indigo-core: cp4_login status=200 user_id_present=true device_id_present=true access_token_len={} response_zeroized={zeroized}",
            login_ok.access_token.len()
        );
        if !zeroized {
            return Err((75, "login response not wiped"));
        }

        let root = Path::new(STORE_ROOT);
        let mut env = RealEnv::production();
        let handle =
            guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 76, "guard acquire"))?;
        println!(
            "indigo-e2e: guard_acquire code=ok fresh=true pid={}",
            handle.record.pid
        );

        let pass = cfg.unlock_secret().map_err(|_| (70, "unlock secret"))?;
        println!(
            "indigo-e2e: passphrase_source=test-config passphrase_len={}",
            pass.len()
        );
        let persisted = PersistentStore::open(root, &pass)
            .await
            .map_err(|_| (77, "store open"))?;
        println!("indigo-e2e: store_open=ok");
        let user_id: OwnedUserId = UserId::parse(&login_ok.user_id).map_err(|_| (78, "user id"))?;
        let device: OwnedDeviceId = login_ok.device_id.as_str().into();
        let machine = persisted
            .machine(&user_id, &device)
            .await
            .map_err(|_| (78, "machine"))?;
        let presence = machine.identity_presence();
        let identity_hash = machine.identity_hash_hex();
        println!(
            "indigo-e2e: identity_present ed25519={} curve25519={} identity_hash_redacted=true",
            presence.ed25519_present, presence.curve25519_present
        );
        if !presence.ed25519_present || !presence.curve25519_present {
            return Err((78, "identity missing"));
        }
        let session = Session::new(
            &login_ok.user_id,
            &login_ok.device_id,
            &cfg.hostname,
            &login_ok.access_token,
            &identity_hash,
        )
        .map_err(|_| (79, "session build"))?;
        store::create_session(root, &pass, &session).map_err(|_| (79, "session create"))?;
        let restored = store::load_session(root, &pass).map_err(|_| (79, "session load"))?;
        let epoch = store::load_session_epoch(root).map_err(|_| (79, "epoch read"))?;
        let record_epoch_after = epoch.saturating_add(1);
        println!(
            "indigo-e2e: session_create created=true session_files=2 session_epoch_file_present=true accepted_epoch={epoch} record_epoch_after={record_epoch_after} epoch_e0={record_epoch_after} token_redacted=true"
        );

        // Device-key upload + one-time keys.
        let token = AccessToken::parse(restored.access_token_str()).map_err(|_| (80, "token"))?;
        let otks = machine
            .create_one_time_keys()
            .await
            .map_err(|_| (80, "one time keys"))?;
        let outgoing = machine
            .outgoing_requests()
            .await
            .map_err(|_| (80, "outgoing"))?;
        let mut uploads = 0u32;
        let mut uploaded_total = 0usize;
        for (rid, shape) in &outgoing {
            if shape.path != KEYS_UPLOAD_PATH {
                continue;
            }
            let authorized = shape
                .authorized(RequestAuth::Bearer(&token))
                .map_err(|_| (80, "authorize upload"))?;
            let mut reply = net
                .send(
                    protocol::METHOD_POST,
                    &shape.path,
                    Some(&token),
                    authorized.body(),
                )
                .map_err(|_| (80, "upload ipc"))?;
            if reply.status != 200 {
                println!("indigo-e2e: keys_upload status={}", reply.status);
                return Err((80, "keys upload status"));
            }
            let value: serde_json::Value =
                serde_json::from_slice(shape.body()).map_err(|_| (80, "upload body"))?;
            let key_count = value
                .get("one_time_keys")
                .and_then(|v| v.as_object())
                .map(|o| o.len())
                .unwrap_or(0);
            machine
                .mark_upload_sent(rid, key_count)
                .await
                .map_err(|_| (80, "mark upload"))?;
            uploads += 1;
            uploaded_total += key_count;
            let _ = reply.wipe_and_check();
        }
        println!(
            "indigo-e2e: keys_upload requests={uploads} status_200={uploads} one_time_keys_created={otks} one_time_keys_uploaded={uploaded_total}"
        );
        if uploads == 0 {
            return Err((80, "no device-key upload request"));
        }

        // Outbound Megolm session + initial filtered sync (rooms timeline).
        let room: OwnedRoomId = RoomId::parse(&cfg.room_id).map_err(|_| (81, "room id"))?;
        machine
            .ensure_outbound_group_session(&room)
            .await
            .map_err(|_| (81, "outbound session"))?;
        let path0 = sync_path_initial_filtered();
        if path0.len() > protocol::MAX_PATH {
            return Err((81, "sync path length"));
        }
        let mut reply = net
            .send(protocol::METHOD_GET, &path0, Some(&token), &[])
            .map_err(|_| (81, "sync ipc"))?;
        if reply.status != 200 {
            println!("indigo-e2e: sync_initial status={}", reply.status);
            return Err((81, "sync status"));
        }
        let mut sync_body = reply.body().to_vec();
        let parsed = sync::parse_sync_response(&mut sync_body).map_err(|_| (81, "sync parse"))?;
        let outcome = machine
            .process_sync(&parsed)
            .await
            .map_err(|_| (81, "sync process"))?;
        machine
            .store_custom_string(NEXT_BATCH_KEY, &parsed.next_batch)
            .await
            .map_err(|_| (81, "store next_batch"))?;
        println!(
            "indigo-e2e: sync_initial status=200 next_batch_present=true joined_rooms={} timeline_events={} decrypted_events={} unable_to_decrypt={}",
            outcome.joined_rooms,
            parsed.timeline_events_total,
            outcome.decrypted_events,
            outcome.unable_to_decrypt
        );
        let _ = reply.wipe_and_check();

        let outbox = OutboundQueue::open(root, &pass, QueueCaps::default())
            .map_err(|_| (90, "outbox open"))?;
        println!("indigo-e2e: outbox_open=ok pending={}", outbox.len());
        machine
            .store_custom_u64(BOOT_COUNT_KEY, 1)
            .await
            .map_err(|_| (90, "boot count"))?;

        // Encrypted-at-rest scan of session/store/outbox before send.
        let keys = machine.identity_public_keys_for_scan();
        let (files, bytes, hits) = disk_scan_cp4(
            root,
            &pass,
            &token,
            &keys,
            &cfg.canary_message,
            cfg.password(),
        )
        .map_err(|_| (87, "disk scan"))?;
        println!(
            "indigo-e2e: disk_plaintext_scan clean={} files_scanned={files} bytes_scanned={bytes} hits={hits}",
            hits == 0
        );
        if hits != 0 {
            return Err((87, "plaintext on disk"));
        }
        let identity_match = identity_hash == restored.identity_hash;
        println!(
            "indigo-e2e: session_identity identity_match={identity_match} session_epoch={epoch}"
        );

        let core = CoreState {
            cfg,
            net,
            pass,
            persisted,
            machine,
            session: restored,
            guard: handle,
            outbox,
        };
        core.log_session_files();
        self.core = Some(core);
        self.ui.vm.status = Status::Online;
        self.ui.vm.banner = None;
        let vm = self.ui.vm.clone();
        self.ui = UiState::new(vm);
        let h = self.log_frame("session_created");
        println!(
            "indigo-e2e: session_create_done epoch_e0={epoch} frame_hash={h:016x} transcript_lines=0"
        );
        self.session_creating = false;
        Ok(())
    }

    async fn resume(&mut self) -> Result<(), (u8, &'static str)> {
        let cfg = self.cfg.take().ok_or((70, "test config"))?;
        let root = Path::new(STORE_ROOT);
        let net = E2eNet::open()?;

        let mut env = RealEnv::production();
        let had_lock = root.join("guard.lock").exists();
        if had_lock {
            if let Ok(insp) = guard::inspect(&mut env, STORE_ROOT) {
                println!(
                    "indigo-e2e: guard_reclaim same_boot={} pid_live={} stale={} reason={} reason_from_previous_boot=true",
                    insp.same_boot, insp.pid_live, insp.stale, insp.reason
                );
            }
        }
        let handle =
            guard::acquire(&mut env, STORE_ROOT).map_err(|e| guard_fail(e, 72, "guard reclaim"))?;
        println!(
            "indigo-e2e: guard_acquire code=ok reclaimed={} pid={}",
            had_lock, handle.record.pid
        );

        let pass = cfg.unlock_secret().map_err(|_| (70, "unlock secret"))?;
        println!(
            "indigo-e2e: passphrase_source=test-config passphrase_len={}",
            pass.len()
        );
        let older = fs::read(store::session_path(root)).map_err(|_| (74, "session older read"))?;
        let stored_before = store::load_session_epoch(root).map_err(|_| (74, "epoch before"))?;
        let session = store::load_session(root, &pass).map_err(|_| (74, "session restore"))?;
        session
            .verify_homeserver(&cfg.hostname)
            .map_err(|_| (74, "session homeserver"))?;
        let stored_after = store::load_session_epoch(root).map_err(|_| (74, "epoch after"))?;
        let claimed_epoch = stored_after;
        let record_epoch_after = stored_after.saturating_add(1);
        let no_regression = stored_after > stored_before && stored_after >= stored_before;
        println!(
            "indigo-e2e: session_restore claimed_epoch={claimed_epoch} stored_before={stored_before} stored_after={stored_after} record_epoch_after={record_epoch_after} no_regression={no_regression}"
        );

        // Anti-rollback proof: save the older session.enc (claimed epoch), let
        // load_session advance the record, swap the older record back and
        // require StoreError::Corrupt("session_rollback"), then restore.
        let newer = fs::read(store::session_path(root)).map_err(|_| (74, "session newer read"))?;
        fs::write(store::session_path(root), &older).map_err(|_| (74, "rollback swap"))?;
        let rollback = store::load_session(root, &pass);
        let rollback_ok = matches!(
            &rollback,
            Err(e) if e.code() == "E_STORE_CORRUPT" && e.reason() == "session_rollback"
        );
        println!(
            "indigo-e2e: rollback_rejected rejected={rollback_ok} code=E_STORE_CORRUPT reason=session_rollback"
        );
        fs::write(store::session_path(root), &newer).map_err(|_| (74, "rollback restore"))?;
        let restored_ok = fs::read(store::session_path(root))
            .map(|b| b == newer)
            .unwrap_or(false);
        println!("indigo-e2e: rollback_restored restored={restored_ok}");
        if !no_regression || !rollback_ok || !restored_ok {
            return Err((74, "rollback guard"));
        }

        let persisted = PersistentStore::open(root, &pass)
            .await
            .map_err(|_| (77, "store open"))?;
        println!("indigo-e2e: resume_store_open=ok");
        let user_id: OwnedUserId = UserId::parse(&session.user_id).map_err(|_| (78, "user id"))?;
        let device: OwnedDeviceId = session.device_id.as_str().into();
        let machine = persisted
            .machine(&user_id, &device)
            .await
            .map_err(|_| (78, "machine"))?;
        let identity_match = machine.identity_hash_hex() == session.identity_hash;
        println!("indigo-e2e: resume_identity identity_match={identity_match}");
        if !identity_match {
            return Err((78, "identity mismatch"));
        }
        if let Some(since) = machine
            .load_custom_string(NEXT_BATCH_KEY)
            .await
            .map_err(|_| (80, "next_batch load"))?
        {
            sync_path_since_filtered(&since).map_err(|_| (80, "next_batch invalid"))?;
        }
        let transcript_raw = machine
            .load_custom_string(TRANSCRIPT_KEY)
            .await
            .map_err(|_| (79, "transcript load"))?;
        let transcript = transcript::parse_persisted_transcript(transcript_raw.as_deref())
            .map_err(|reason| (79, reason))?;
        let outbox = OutboundQueue::open(root, &pass, QueueCaps::default())
            .map_err(|_| (90, "outbox open"))?;
        let boots = machine
            .load_custom_u64(BOOT_COUNT_KEY)
            .await
            .map_err(|_| (90, "boot count"))?
            .unwrap_or(1)
            .saturating_add(1);
        machine
            .store_custom_u64(BOOT_COUNT_KEY, boots)
            .await
            .map_err(|_| (90, "boot count store"))?;
        println!(
            "indigo-e2e: outbox_open=ok pending={} boots={boots}",
            outbox.len()
        );

        let mut vm = ViewModel::new(Status::Online);
        vm.transcript = transcript;
        vm.draft = String::new();
        vm.cursor = 0;
        vm.banner = None;
        self.ui = UiState::new(vm);
        let h = self.log_frame("resume");
        let digest = transcript_digest(&self.ui.vm.transcript);
        println!(
            "indigo-e2e: resume_ready epoch={stored_after} stored_before={stored_before} no_regression={no_regression} transcript_lines={} transcript_hash={digest} boots={boots} frame_hash={h:016x}",
            self.ui.vm.transcript.len()
        );

        let core = CoreState {
            cfg,
            net,
            pass,
            persisted,
            machine,
            session,
            guard: handle,
            outbox,
        };
        self.core = Some(core);
        Ok(())
    }

    async fn send_message(&mut self, text: String) -> Result<(), (u8, &'static str)> {
        let Some(core) = self.core.as_mut() else {
            self.ui.fail_send("E_SEND_NO_SESSION");
            println!("indigo-e2e: send_failed reason=E_SEND_NO_SESSION no_panic=true");
            self.log_frame("send_failed");
            return Ok(());
        };
        let result = core.send_message(&text).await;
        let transcript_json =
            serde_json::to_string(&self.ui.vm.transcript).unwrap_or_else(|_| "[]".into());
        let stored = if result.is_ok() {
            if let Some(core) = self.core.as_mut() {
                core.machine
                    .store_custom_string(TRANSCRIPT_KEY, &transcript_json)
                    .await
                    .is_ok()
            } else {
                false
            }
        } else {
            false
        };
        match result {
            Ok(report) => {
                self.ui.confirm_send();
                let h = self.log_frame("send");
                let digest = transcript_digest(&self.ui.vm.transcript);
                let lines = self.ui.vm.transcript.len();
                println!(
                    "indigo-e2e: send seq={lines} status={} event_ack={} ciphertext_hides_plaintext={} outbox_removed={} transcript_stored={stored} roundtrip_sync_status={} roundtrip_timeline_events={} roundtrip_encrypted_events={} frame_hash={h:016x} transcript_lines={lines} transcript_hash={digest} draft_len={} cursor={}",
                    report.status,
                    report.event_ack,
                    report.hides_plaintext,
                    report.outbox_removed,
                    report.sync_status,
                    report.timeline_events,
                    report.encrypted_events,
                    self.ui.vm.draft.chars().count(),
                    self.ui.vm.clamped_cursor(),
                );
            }
            Err(reason) => {
                self.ui.fail_send(reason);
                println!("indigo-e2e: send_failed reason={reason} no_panic=true");
                self.log_frame("send_failed");
            }
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), (u8, &'static str)> {
        let Some(mut core) = self.core.take() else {
            return Ok(());
        };
        core.net.stop();
        let close_ok = core.persisted.close().await.is_ok();
        let pending = core.outbox.len();

        let root = Path::new(STORE_ROOT);
        let mut fsynced = 0usize;
        for rel in ["session.enc", "session-key.enc", "session-epoch"] {
            if let Ok(f) = File::open(root.join(rel)) {
                if f.sync_all().is_ok() {
                    fsynced += 1;
                }
            }
        }
        let dir_synced = File::open(root).and_then(|d| d.sync_all()).is_ok();

        // On-disk plaintext scan including the exact transcript plaintexts.
        let mut needles: Vec<Vec<u8>> = self
            .ui
            .vm
            .transcript
            .iter()
            .map(|l| l.text.as_bytes().to_vec())
            .collect();
        needles.push(core.cfg.password().as_bytes().to_vec());
        needles.push(core.pass.as_str().as_bytes().to_vec());
        needles.push(core.cfg.canary_message.as_bytes().to_vec());
        if let Ok(tok) = AccessToken::parse(core.session.access_token_str()) {
            needles.push(tok.expose_for_session().as_bytes().to_vec());
        }
        let keys = core.machine.identity_public_keys_for_scan();
        needles.push(keys.0.into_bytes());
        needles.push(keys.1.into_bytes());
        let refs: Vec<&[u8]> = needles.iter().map(|v| v.as_slice()).collect();
        let (files, bytes, hits) =
            store::scan_files_for_needles(root, &refs).unwrap_or((0, 0, usize::MAX));

        let mut env = RealEnv::production();
        let guard_ok = guard::release(&mut env, &core.guard).is_ok();
        let clean = close_ok && guard_ok && dir_synced && pending == 0 && hits == 0;
        println!(
            "indigo-e2e: shutdown clean={clean} store_closed={close_ok} fsynced={} files_fsynced={fsynced} dir_fsynced={dir_synced} guard_released={guard_ok} outbox_pending={pending} disk_plaintext_scan_clean={} files_scanned={files} bytes_scanned={bytes} hits={hits}",
            fsynced == 3 && dir_synced,
            hits == 0
        );
        if !clean {
            return Err((94, "shutdown verify"));
        }
        println!("indigo-e2e: done exit=0");
        Ok(())
    }

    async fn handle_event(&mut self, ev: RawEvent) -> Result<bool, (u8, &'static str)> {
        match ev.kind {
            TOUCH_DOWN => {
                println!("indigo-e2e: touch x={} y={} t_us={}", ev.x, ev.y, ev.t_us);
                let events = self.ui.handle_touch_down(ev.x, ev.y, ev.t_us);
                for out in events {
                    match out {
                        UiEvent::Send(text) => {
                            let len = text.chars().count();
                            println!(
                                "indigo-e2e: send_ui count={} text_len={len} t_us={}",
                                self.ui.sent_count, ev.t_us
                            );
                            self.send_message(text).await?;
                        }
                        UiEvent::Edit => {
                            println!(
                                "indigo-e2e: edit draft_len={} cursor={} t_us={}",
                                self.ui.vm.draft.chars().count(),
                                self.ui.vm.clamped_cursor(),
                                ev.t_us
                            );
                            self.log_frame("edit");
                        }
                        UiEvent::Focus(focused) => {
                            println!("indigo-e2e: focus={focused} t_us={}", ev.t_us);
                            self.log_frame("focus");
                        }
                        UiEvent::StatusTap => {
                            if self.core.is_none() && self.fresh {
                                if !self.session_creating {
                                    self.create_session().await?;
                                }
                            } else if self.core.is_some() && !self.fresh {
                                self.shutdown().await?;
                                self.done = true;
                                return Ok(true);
                            }
                        }
                    }
                }
            }
            LIFECYCLE => {
                if ev.value == LIFECYCLE_QUIT {
                    println!("indigo-e2e: exit reason=quit");
                    self.done = true;
                    return Ok(true);
                }
                let draft_before = self.ui.vm.draft.chars().count();
                let cursor_before = self.ui.vm.clamped_cursor();
                let handled = self.ui.on_lifecycle(ev.value);
                let draft_after = self.ui.vm.draft.chars().count();
                let cursor_after = self.ui.vm.clamped_cursor();
                let intact = draft_before == draft_after && cursor_before == cursor_after;
                if ev.value == FOCUS_LOST {
                    println!(
                        "indigo-e2e: lifecycle=focus_lost t_us={} draft_len={draft_after} cursor={cursor_after} draft_intact={intact}",
                        ev.t_us
                    );
                } else if ev.value == FOCUS_GAINED {
                    println!(
                        "indigo-e2e: lifecycle=focus_gained t_us={} draft_len={draft_after} cursor={cursor_after} draft_intact={intact}",
                        ev.t_us
                    );
                    self.log_frame("after_unlock");
                } else if !handled {
                    println!("indigo-e2e: lifecycle value={}", ev.value);
                }
            }
            TEXT => {
                if let Some(ch) = char::from_u32(ev.value as u32) {
                    self.ui.insert(ch);
                    println!(
                        "indigo-e2e: text draft_len={} cursor={}",
                        self.ui.vm.draft.chars().count(),
                        self.ui.vm.clamped_cursor()
                    );
                    self.log_frame("text");
                }
            }
            _ => {}
        }
        Ok(false)
    }
}

async fn run_app() -> Result<ExitCode, (u8, &'static str)> {
    println!("indigo-e2e: start width=720 height=1600 band_rows=32 target=stage3");
    let screen = Screen::open().map_err(|_| (91, "screen open"))?;
    let events = fb::open_events().map_err(|_| (92, "events open"))?;
    println!("indigo-e2e: display_open=ok");

    let root = Path::new(STORE_ROOT);
    let fresh = !(store::session_path(root).exists() || store::session_key_path(root).exists());
    let cfg = load_test_config()?;

    let mut app = if fresh {
        println!("indigo-e2e: boot_mode=fresh");
        App {
            screen,
            events,
            theme: Theme::dark(),
            ui: UiState::new(ViewModel::new(Status::Offline)),
            cfg: Some(cfg),
            core: None,
            fresh: true,
            session_creating: false,
            done: false,
        }
    } else {
        println!("indigo-e2e: boot_mode=resume");
        let mut vm = ViewModel::new(Status::Connecting);
        vm.banner = Some("Restoring".to_string());
        App {
            screen,
            events,
            theme: Theme::dark(),
            ui: UiState::new(vm),
            cfg: Some(cfg),
            core: None,
            fresh: false,
            session_creating: false,
            done: false,
        }
    };

    // `Cap::Net` denial probes (expect EACCES / 13; the process exits 60 if
    // any socket creation is allowed).
    net_denied_check()?;

    if fresh {
        let h = app.log_frame("first_boot");
        println!(
            "indigo-e2e: empty_ready band_zero=true transcript_lines=0 status=offline frame_hash={h:016x}"
        );
    } else {
        app.resume().await?;
    }

    loop {
        let readable = fb::wait_readable(&app.events, POLL_TIMEOUT_MS).map_err(|_| (93, "poll"))?;
        if readable {
            let mut quit = false;
            loop {
                match fb::read_event(&mut app.events) {
                    Ok(ev) => {
                        if app.handle_event(ev).await? {
                            quit = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        quit = true;
                        break;
                    }
                    Err(_) => {
                        quit = true;
                        break;
                    }
                }
                match fb::wait_readable(&app.events, 0) {
                    Ok(true) => continue,
                    _ => break,
                }
            }
            if quit {
                break;
            }
        }
        if app.done {
            break;
        }
    }
    println!("indigo-e2e: exit reason=clean done={}", app.done);
    Ok(ExitCode::SUCCESS)
}

pub fn main() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            println!("indigo-e2e: result=fail exit=90 detail=runtime");
            return ExitCode::from(90);
        }
    };
    match rt.block_on(run_app()) {
        Ok(code) => code,
        Err((code, detail)) => {
            println!("indigo-e2e: result=fail exit={code} detail={detail}");
            ExitCode::from(code)
        }
    }
}

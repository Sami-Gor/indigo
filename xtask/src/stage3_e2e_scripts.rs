//! Embedded Stage 3 E2E viewer scripts (verbatim from the retired Python runner).

pub(crate) const VIEWER_HEADER: &str = r#####"#!/usr/bin/env python3
import hashlib, json, os, re, sys, time
sys.path.insert(0, os.environ["INDIGO_E2E_TOOLS"])
import guest

g = guest.Session(sys.argv[1], log_out=os.environ.get("INDIGO_E2E_LOG", ""))
ECHO = os.environ["INDIGO_E2E_EVIDENCE"]
SHOTS = os.environ["INDIGO_E2E_SCREENSHOTS"]
EV = {"boot": "__BOOT_LABEL__", "phases": {}, "errors": []}

def record(pid, checks, evidence, status="PASS"):
    entry = EV["phases"].get(pid)
    if entry is None:
        EV["phases"][pid] = {"status": status, "checks": list(checks), "evidence": dict(evidence)}
    else:
        if status == "FAIL" or entry["status"] == "FAIL":
            entry["status"] = "FAIL"
        entry["checks"].extend(checks)
        entry["evidence"].update(evidence)

def phase(pid, fn):
    try:
        checks, evidence = fn()
        record(pid, checks, evidence)
        print("stage3-e2e: " + pid + " PASS", file=sys.stderr, flush=True)
    except SystemExit as se:
        if se.code in (0, guest.EXIT_REBOOT, guest.EXIT_POWER_CUT):
            raise
        EV["errors"].append(pid + ": guest failure exit " + str(se.code))
        record(pid, [], {"error": "guest failure exit " + str(se.code)}, status="FAIL")
        g.save_log()
        raise
    except BaseException as exc:
        EV["errors"].append(pid + ": " + str(exc))
        record(pid, [], {"error": str(exc)}, status="FAIL")
        g.save_log()
        print("stage3-e2e: " + pid + " FAIL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)

def transcript_digest(texts):
    h = hashlib.sha256()
    for item in texts:
        if isinstance(item, tuple):
            kind, body = item
        else:
            kind, body = "out", item
        h.update(kind.encode() + b"|" + body.encode() + b"\n")
    return h.hexdigest()

def latest_line(prefix):
    lines = [l for l in g.everything().splitlines() if prefix in l]
    if not lines:
        raise RuntimeError("missing log line: " + prefix)
    return lines[-1]

def field(line, key):
    m = re.search(r"(?:^|\s)" + re.escape(key) + r"=(\S+)", line)
    return m.group(1) if m else ""

def boot_home_net_core():
    g.boot()
    before = g.home_shown()
    g.launch("indigo-net")
    g.until("indigo-net listens", lambda: "indigo-net: listening path=/dev/violet/ipc/listen/indigo-net" in g.everything(), 90)
    g.until("indigo-net returns Home", lambda: g.home_shown() > before, 90)
    time.sleep(0.15)
    g.launch("indigo-core")

def conclude():
    with open(ECHO, "w", encoding="utf-8") as f:
        json.dump(EV, f, indent=2)
"#####;

pub(crate) const BOOT1_BODY: &str = r#####"
try:
    boot_home_net_core()

    def p1():
        g.wait_for("indigo-e2e: empty_ready", 90)
        frame = g.last_frame("first_boot")
        if not frame:
            raise RuntimeError("missing first_boot frame line")
        if frame.get("band_zero") != "true":
            raise RuntimeError("first frame band_zero is not true")
        if frame.get("transcript_lines") != "0":
            raise RuntimeError("empty state is not empty: transcript_lines=" + str(frame.get("transcript_lines")))
        if frame.get("status") != "offline":
            raise RuntimeError("initial status is not offline: " + str(frame.get("status")))
        hits = g.band_indigo_hits()
        if hits != 0:
            raise RuntimeError(f"{hits} Indigo pixels in scanout rows 0..31")
        first = g.first_indigo_row()
        if first < 32:
            raise RuntimeError(f"Indigo pixel above y=32 (first Indigo row {first})")
        g.save_screenshot(os.path.join(SHOTS, "01-first-boot.png"))
        return (
            ["empty_transcript_rendered", "band_zero_rows_0_31", "scanout_band_clean",
             "no_pixels_above_y32"],
            {"frame_hash": frame["frame_hash"], "band_zero": True, "transcript_lines": 0,
             "transcript_hash": frame.get("transcript_hash", ""), "scanout_band_hits": hits,
             "first_indigo_row": first, "screenshot": "01-first-boot.png"},
        )

    def p2():
        g.wait_for("indigo-core: network_denied=true", 90)
        denial = latest_line("indigo-core: network_denied=true")
        for token in ("tcp_errno=13", "udp_errno=13", "tcp6_errno=13", "udp6_errno=13", "expected=EACCES"):
            if token not in denial:
                raise RuntimeError("denial probe line missing " + token)
        g.press("status")
        g.wait_for("indigo-e2e: session_create_done", 300)
        text = g.everything()
        m = re.search(r"indigo-e2e: session_create created=true session_files=2 session_epoch_file_present=true accepted_epoch=(\d+) record_epoch_after=(\d+) epoch_e0=(\d+) token_redacted=true", text)
        if not m:
            raise RuntimeError("session_create line missing or malformed")
        accepted, record_after, e0 = int(m.group(1)), int(m.group(2)), int(m.group(3))
        files = {}
        for m2 in re.finditer(r"indigo-e2e: session_file rel=(\S+) size=(\d+) sha256=([0-9a-f]{64})", text):
            files[m2.group(1)] = {"size": int(m2.group(2)), "sha256": m2.group(3)}
        for rel in ("session.enc", "session-epoch"):
            if rel not in files:
                raise RuntimeError("missing session file digest for " + rel)
        if not re.search(r"indigo-net: http_request id=\d+ method=POST path=/_matrix/client/v3/login status=200 body_bytes=\d+ tls=TLSv1\.3", text):
            raise RuntimeError("login did not go through indigo-net over TLS 1.3")
        frame = g.last_frame("session_created")
        if not frame or frame.get("status") != "online":
            raise RuntimeError("session_created frame missing or not online")
        g.save_screenshot(os.path.join(SHOTS, "02-session-created.png"))
        return (
            ["session_created", "session_enc_and_epoch_written", "epoch_recorded",
             "cap_net_denied_eacces", "login_tls13"],
            {"epoch_e0": e0, "accepted_epoch": accepted, "record_epoch_after": record_after,
             "session_files": files, "frame_hash": frame["frame_hash"],
             "denial": {"tcp_errno": 13, "udp_errno": 13, "tcp6_errno": 13, "udp6_errno": 13},
             "screenshot": "02-session-created.png"},
        )

    def p3():
        text = g.everything()
        for target, reason in (("127.0.0.1", "loopback"), ("169.254.169.254", "link-local")):
            want = f"indigo-net: egress_blocked target={target} resolved={target} reason={reason} connect_attempted=false"
            if want not in text:
                raise RuntimeError("egress guard did not block " + target)
        before = g.last_frame()
        if not before:
            raise RuntimeError("no frame before send")
        before_hash = before["frame_hash"]
        g.type_text("HELLO")
        g.until("draft length 5", lambda: (g.last_frame() or {}).get("draft_len") == "5", 30)
        g.press("send")
        g.until("send complete", lambda: any(re.search(r"indigo-e2e: send seq=\d+ status=200 event_ack=true ciphertext_hides_plaintext=true", l) for l in g.everything().splitlines()), 180)
        send_line = latest_line("indigo-e2e: send seq=")
        if "status=200" not in send_line or "event_ack=true" not in send_line:
            raise RuntimeError("send did not succeed: " + send_line)
        if "ciphertext_hides_plaintext=true" not in send_line:
            raise RuntimeError("ciphertext did not hide plaintext")
        if "outbox_removed=true" not in send_line or "transcript_stored=true" not in send_line:
            raise RuntimeError("outbox/transcript persistence missing on send")
        if "roundtrip_sync_status=200" not in send_line:
            raise RuntimeError("send round-trip sync did not return 200: " + send_line)
        after_hash = field(send_line, "frame_hash")
        if after_hash == before_hash:
            raise RuntimeError("frame_hash did not change after send")
        if not re.search(r"indigo-net: http_request id=\d+ method=PUT path=/_matrix/client/v3/rooms/<redacted>/send/m\.room\.encrypted/<redacted> status=200 body_bytes=\d+ tls=TLSv1\.3", g.everything()):
            raise RuntimeError("send did not go through indigo-net over TLS 1.3")
        g.save_screenshot(os.path.join(SHOTS, "03-message-sent.png"))
        return (
            ["message_sent_tls13", "transcript_frame_changed", "egress_guard_blocks_loopback_linklocal"],
            {"frame_hash_before": before_hash, "frame_hash_after": after_hash,
             "transcript_lines": int(field(send_line, "transcript_lines")),
             "transcript_hash": field(send_line, "transcript_hash"),
             "roundtrip_sync_status": 200,
             "roundtrip_timeline_events": int(field(send_line, "roundtrip_timeline_events") or 0),
             "egress_blocked": ["127.0.0.1", "169.254.169.254"],
             "screenshot": "03-message-sent.png"},
        )

    def p4():
        g.type_text("AB")
        g.until("draft length 2", lambda: (g.last_frame() or {}).get("draft_len") == "2", 30)
        pre = g.last_frame()
        if not pre:
            raise RuntimeError("no frame before lock")
        pre_hash = pre["frame_hash"]
        g.save_screenshot(os.path.join(SHOTS, "04-lock-draft.png"))
        g.lock()
        # Wait for the Open Runtime's own screen-off transition, not only the
        # app's lifecycle event: power.asleep is set before "[open] screen off"
        # is logged, and only then is a following press a screen-on press
        # rather than another pending short press.
        g.until("screen off", lambda: "[open] screen off" in g.everything(), 30)
        g.until("focus lost", lambda: "indigo-e2e: lifecycle=focus_lost" in g.everything(), 30)
        lost = latest_line("indigo-e2e: lifecycle=focus_lost")
        if "draft_intact=true" not in lost or "draft_len=2" not in lost:
            raise RuntimeError("lock did not preserve draft: " + lost)
        g.unlock("0000")
        g.until("screen on", lambda: "[open] screen on" in g.everything(), 30)
        g.until("focus gained", lambda: "indigo-e2e: lifecycle=focus_gained" in g.everything(), 30)
        gained = latest_line("indigo-e2e: lifecycle=focus_gained")
        if "draft_intact=true" not in gained or "draft_len=2" not in gained:
            raise RuntimeError("unlock did not preserve draft: " + gained)
        g.until("frame after unlock", lambda: g.last_frame("after_unlock") is not None, 60)
        post = g.last_frame("after_unlock")
        if post["frame_hash"] != pre_hash:
            raise RuntimeError(f"frame changed across lock ({pre_hash} -> {post['frame_hash']})")
        if post.get("draft_len") != "2":
            raise RuntimeError("draft length after unlock is not 2")
        text_after_unlock = g.everything()
        if "home: power sheet" in text_after_unlock:
            raise RuntimeError("Home power sheet opened during lock/unlock; app lost foreground")
        if text_after_unlock.rfind("[open] screen off") > text_after_unlock.rfind("[open] screen on"):
            raise RuntimeError("screen turned off again after unlock")
        gained_at = text_after_unlock.rfind("indigo-e2e: lifecycle=focus_gained")
        lost_at = text_after_unlock.rfind("indigo-e2e: lifecycle=focus_lost")
        if lost_at > gained_at:
            raise RuntimeError("app lost focus after unlock before typing")
        g.save_screenshot(os.path.join(SHOTS, "05-unlock-draft.png"))
        g.type_text("\b\b")
        g.until("draft cleared", lambda: any("draft_len=0 " in l and "cursor=0 " in l for l in g.frame_lines()), 30)
        return (
            ["lock_unlock_draft_preserved", "frame_hash_stable_across_lock"],
            {"draft_len": 2, "draft_intact": True, "frame_hash_before": pre_hash,
             "frame_hash_after": post["frame_hash"], "same_hash": True,
             "screenshots": ["04-lock-draft.png", "05-unlock-draft.png"]},
        )

    phase("P1", p1)
    phase("P2", p2)
    phase("P3", p3)
    phase("P4", p4)
    g.reboot()
finally:
    conclude()
"#####;

pub(crate) const BOOT2_BODY: &str = r#####"
try:
    boot_home_net_core()
    E0 = int(os.environ["INDIGO_E2E_E0"])

    def p5():
        g.wait_for("indigo-e2e: resume_ready", 240)
        text = g.everything()
        m = re.search(r"indigo-e2e: session_restore claimed_epoch=(\d+) stored_before=(\d+) stored_after=(\d+) record_epoch_after=(\d+) no_regression=(true|false)", text)
        if not m:
            raise RuntimeError("session_restore line missing or malformed")
        claimed, before, after, rec, noreg = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(5)
        if noreg != "true":
            raise RuntimeError("epoch regressed across reboot")
        if claimed != E0 or after != E0 or before != E0 - 1:
            raise RuntimeError(f"epoch restore mismatch: claimed={claimed} stored_after={after} stored_before={before} E0={E0}")
        if not re.search(r"indigo-e2e: rollback_rejected rejected=true code=E_STORE_CORRUPT reason=session_rollback", text):
            raise RuntimeError("older session.enc was not rejected as session_rollback")
        if "indigo-e2e: rollback_restored restored=true" not in text:
            raise RuntimeError("session.enc was not restored after rollback test")
        if not re.search(r"indigo-e2e: guard_reclaim same_boot=false pid_live=(true|false) stale=true reason=different_boot reason_from_previous_boot=true", text):
            raise RuntimeError("stale guard lock from boot 1 was not reclaimed")
        if not re.search(r"indigo-e2e: guard_acquire code=ok reclaimed=true pid=\d+", text):
            raise RuntimeError("guard_acquire reclaim log missing")
        frame = g.last_frame("resume")
        if not frame:
            raise RuntimeError("missing resume frame")
        want_digest = transcript_digest(["HELLO"])
        if frame.get("transcript_lines") != "1" or frame.get("transcript_hash") != want_digest:
            raise RuntimeError("boot 1 transcript did not survive reboot")
        if frame.get("status") != "online":
            raise RuntimeError("resumed status is not online")
        return (
            ["session_restored_same_epoch", "no_epoch_regression", "session_rollback_rejected",
             "rollback_restore_ok", "stale_guard_reclaimed", "transcript_loaded_after_reboot"],
            {"epoch_e0": E0, "claimed_epoch": claimed, "stored_epoch_before": before,
             "stored_epoch_after": after, "record_epoch_after": rec, "no_regression": True,
             "rollback_rejected": True, "rollback_code": "E_STORE_CORRUPT",
             "rollback_reason": "session_rollback", "rollback_restored": True,
             "guard_reclaim": "different_boot", "frame_hash": frame["frame_hash"],
             "transcript_lines": 1, "transcript_hash": frame["transcript_hash"]},
        )

    def p6():
        messages = ["ALPHA", "BRAVO", "CHARLIE"]
        for msg in messages:
            before_sends = g.everything().count("indigo-e2e: send seq=")
            g.type_text(msg)
            g.until("draft length " + str(len(msg)), lambda msg=msg: (g.last_frame() or {}).get("draft_len") == str(len(msg)), 30)
            g.press("send")
            g.until("send complete for " + msg, lambda before_sends=before_sends: g.everything().count("indigo-e2e: send seq=") > before_sends, 180)
            line = latest_line("indigo-e2e: send seq=")
            if "status=200" not in line or "event_ack=true" not in line:
                raise RuntimeError("send failed for " + msg + ": " + line)
            if "transcript_stored=true" not in line:
                raise RuntimeError("transcript was not persisted for " + msg)
        final = g.last_frame()
        want_digest = transcript_digest(["HELLO", "ALPHA", "BRAVO", "CHARLIE"])
        if not final:
            raise RuntimeError("missing final frame after sends")
        if final.get("transcript_lines") != "4" or final.get("transcript_hash") != want_digest:
            raise RuntimeError("transcript order/content mismatch before reboot")
        if final.get("draft_len") != "0" or final.get("status") != "online":
            raise RuntimeError("final pre-reboot frame state is not settled")
        g.save_screenshot(os.path.join(SHOTS, "06-stanzas-before-reboot.png"))
        return (
            ["several_messages_sent", "transcript_order_intact_before_reboot"],
            {"messages": len(messages), "transcript_lines": 4, "transcript_hash": want_digest,
             "frame_hash": final["frame_hash"], "screenshot": "06-stanzas-before-reboot.png"},
        )

    phase("P5", p5)
    phase("P6", p6)
    g.reboot()
finally:
    conclude()
"#####;

pub(crate) const BOOT3_BODY: &str = r#####"
try:
    boot_home_net_core()
    want_frame = os.environ["INDIGO_E2E_FINAL_FRAME"]
    want_digest = os.environ["INDIGO_E2E_FINAL_TRANSCRIPT"]

    def p6():
        g.wait_for("indigo-e2e: resume_ready", 240)
        frame = g.last_frame("resume")
        if not frame:
            raise RuntimeError("missing resume frame after reboot")
        if frame.get("transcript_lines") != "4":
            raise RuntimeError("transcript lines after reboot: " + str(frame.get("transcript_lines")))
        if frame.get("transcript_hash") != want_digest:
            raise RuntimeError("transcript order/content changed across reboot")
        if frame.get("frame_hash") != want_frame:
            raise RuntimeError(f"frame_hash not stable across reboot ({frame.get('frame_hash')} != {want_frame})")
        if frame.get("draft_len") != "0" or frame.get("status") != "online":
            raise RuntimeError("resumed frame state is not identical")
        g.save_screenshot(os.path.join(SHOTS, "07-resumed-after-reboot.png"))
        return (
            ["transcript_order_intact_after_reboot", "frame_hash_stable_across_reboot"],
            {"transcript_lines": 4, "transcript_hash": frame["transcript_hash"],
             "frame_hash_before_reboot": want_frame, "frame_hash_after_reboot": frame["frame_hash"],
             "same_frame_hash": True, "screenshot_after_reboot": "07-resumed-after-reboot.png"},
        )

    def p7():
        g.press("status")
        g.until("shutdown log", lambda: "indigo-e2e: shutdown " in g.everything(), 90)
        g.wait_for("indigo-e2e: done exit=0", 60)
        g.until("core exited 0", lambda: re.search(r"indigo-core \(pid \d+\) exited with status 0", g.everything()) is not None, 60)
        g.until("net done", lambda: "indigo-net: stage2_cp3=done exit=0" in g.everything(), 60)
        g.until("net exited 0", lambda: re.search(r"indigo-net \(pid \d+\) exited with status 0", g.everything()) is not None, 60)
        line = latest_line("indigo-e2e: shutdown ")
        required = {
            "clean": "true", "store_closed": "true", "fsynced": "true",
            "dir_fsynced": "true", "guard_released": "true", "outbox_pending": "0",
            "disk_plaintext_scan_clean": "true", "hits": "0",
        }
        for key, value in required.items():
            if field(line, key) != value:
                raise RuntimeError(f"shutdown {key}={field(line, key)} (want {value})")
        if field(line, "files_fsynced") != "3":
            raise RuntimeError("expected 3 fsynced state files, got " + field(line, "files_fsynced"))
        g.assert_healthy()
        g.save_log()
        return (
            ["graceful_shutdown", "state_files_fsynced", "disk_plaintext_scan_clean",
             "guard_released", "no_panic_or_restart_loop"],
            {"store_closed": True, "fsynced": True, "files_fsynced": 3,
             "dir_fsynced": True, "guard_released": True, "outbox_pending": 0,
             "disk_plaintext_scan_clean": True, "hits": 0,
             "core_exit": 0, "net_exit": 0},
        )

    phase("P6", p6)
    phase("P7", p7)
finally:
    conclude()
"#####;

pub(crate) const UNTRUSTED_BODY: &str = r#####"
try:
    boot_home_net_core()

    def p3_untrusted():
        g.wait_for("indigo-e2e: empty_ready", 90)
        g.press("status")
        g.wait_for("indigo-e2e: session_create_failed stage=login", 180)
        text = g.everything()
        if not re.search(r"indigo-net: http_request_failed path=/_matrix/client/v3/login code=76 detail=", text):
            raise RuntimeError("untrusted CA: net did not reject TLS with code 76")
        if "indigo-net: result=fail exit=76" not in text:
            raise RuntimeError("untrusted CA: net did not exit cleanly with 76")
        if "panicked at" in text:
            raise RuntimeError("untrusted CA: guest log contains a panic")
        if "indigo-e2e: session_create_failed stage=login rejected=true no_panic=true" not in text:
            raise RuntimeError("untrusted CA: core did not fail cleanly")
        g.until("login_failed frame", lambda: g.last_frame("login_failed") is not None, 90)
        frame = g.last_frame("login_failed")
        if not frame or frame.get("status") != "error":
            raise RuntimeError("untrusted CA: error frame missing")
        if frame.get("band_zero") != "true":
            raise RuntimeError("untrusted CA: frame band not clean")
        g.save_screenshot(os.path.join(SHOTS, "03b-untrusted-ca-rejected.png"))
        g.save_log()
        return (
            ["untrusted_ca_rejected", "tls_error_code_76", "no_crash_no_panic"],
            {"untrusted_net_code": 76, "untrusted_net_exit": 76, "untrusted_panic": False,
             "untrusted_frame_hash": frame["frame_hash"], "untrusted_status": "error",
             "untrusted_screenshot": "03b-untrusted-ca-rejected.png"},
        )

    phase("P3", p3_untrusted)
finally:
    conclude()
"#####;

# Stage 3 E2E — emulator journey results

- **Result:** PASS
- **Timestamp:** 2026-12-24T18:24:35Z
- **Scope:** VioletOS AArch64 QEMU emulator journey only. Full Gate 3C
  (handset touch, display, frame-budget) and Gate 3D (real Wi-Fi/WPA3,
  radio, battery, USB Diagnostics) remain **OPEN** (see `tools/e2e/hil.md`).
- **VioletOS pin:** `262b9f2ac2a462dc34b758f72cc566b5e422dd0c`
- **Machine-readable:** `stage3-e2e.json` (sibling of this file)

| Phase | What | Result | Evidence |
| --- | --- | --- | --- |
| P1 | first boot | **PASS** | frame_hash=665c37fd3576e971, transcript_hash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, transcript_lines=0 |
| P2 | session create | **PASS** | frame_hash=895a8015a570bb81, epoch_e0=2 |
| P3 | message round-trip over TLS 1.3 | **PASS** | frame_hash_after=e3ffa6590b49c771, transcript_hash=dc9e94ef17a8182169007347472380b9ed18fef998c508d2f201644f42fe5dc7, transcript_lines=1 |
| P4 | lock / unlock | **PASS** | frame_hash_after=e7c471b1343dcf21 |
| P5 | reboot + resume | **PASS** | frame_hash=e3ffa6590b49c771, transcript_hash=dc9e94ef17a8182169007347472380b9ed18fef998c508d2f201644f42fe5dc7, epoch_e0=2, transcript_lines=1 |
| P6 | stanza persistence | **PASS** | frame_hash=df2c038cce562651, transcript_hash=08aed52b8cbc5ff95830fafa7ced7564a529f6cfdb2511f1a4fa50fe4af2ee77, transcript_lines=4 |
| P7 | clean shutdown | **PASS** | files_fsynced=3 |

## Checks

- **P1 first boot** — PASS: empty_transcript_rendered, band_zero_rows_0_31, scanout_band_clean, no_pixels_above_y32
- **P2 session create** — PASS: session_created, session_enc_and_epoch_written, epoch_recorded, cap_net_denied_eacces, login_tls13
- **P3 message round-trip over TLS 1.3** — PASS: message_sent_tls13, transcript_frame_changed, egress_guard_blocks_loopback_linklocal, untrusted_ca_rejected, tls_error_code_76, no_crash_no_panic
- **P4 lock / unlock** — PASS: lock_unlock_draft_preserved, frame_hash_stable_across_lock
- **P5 reboot + resume** — PASS: session_restored_same_epoch, no_epoch_regression, session_rollback_rejected, rollback_restore_ok, stale_guard_reclaimed, transcript_loaded_after_reboot
- **P6 stanza persistence** — PASS: several_messages_sent, transcript_order_intact_before_reboot, transcript_order_intact_after_reboot, frame_hash_stable_across_reboot
- **P7 clean shutdown** — PASS: graceful_shutdown, state_files_fsynced, disk_plaintext_scan_clean, guard_released, no_panic_or_restart_loop

## Screenshots (real 720x1600 scanout)

- `01-first-boot.png`
- `02-session-created.png`
- `03-message-sent.png`
- `03b-untrusted-ca-rejected.png`
- `04-lock-draft.png`
- `05-unlock-draft.png`
- `06-stanzas-before-reboot.png`
- `07-resumed-after-reboot.png`

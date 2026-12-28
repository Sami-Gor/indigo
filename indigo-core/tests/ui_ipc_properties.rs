//! Deterministic property tests for bounded UI IPC queue saturation: bursts
//! beyond the publisher/command caps stay bounded and reject deterministically
//! without closing the server or growing queue state.
use std::io::Cursor;

use indigo_core::protocol::{
    read_message, write_message, Reassembler, SendSeq, E_QUEUE_FULL, MSG_ERROR, MSG_SYNC_BATCH,
};
use indigo_core::ui_ipc::{RejectCounts, UiIpcError, UiServer, UiServerEvent};
use indigo_view_model::{
    encode_ui_envelope_into, parse_ui_envelope, LineKind, Status, UiCommand, ViewModel,
    UI_KIND_COMMAND, UI_KIND_COMMAND_ACK, UI_KIND_VIEW_MODEL,
};

fn command_stream(count: usize) -> Vec<u8> {
    let payload = UiCommand::SendMessage {
        text: "burst".to_string(),
    }
    .to_json_bytes()
    .unwrap();
    let mut input = Vec::new();
    let mut send = SendSeq::new();
    for index in 0..count {
        let mut envelope = Vec::new();
        encode_ui_envelope_into(UI_KIND_COMMAND, index as u64 + 1, &payload, &mut envelope);
        write_message(
            &mut input,
            &mut send,
            MSG_SYNC_BATCH,
            index as u32 + 1,
            &envelope,
        )
        .unwrap();
    }
    input
}

#[test]
fn command_burst_over_cap_saturates_deterministically() {
    for cap in 1..=8usize {
        for extra in [1usize, 2, 5, 13, 32] {
            let burst = cap + extra;
            let input = command_stream(burst);

            let run = || -> (Vec<UiServerEvent>, RejectCounts, Vec<u8>, usize, bool) {
                let mut output = Vec::new();
                let mut events = Vec::new();
                let pending;
                let counts;
                let closed;
                {
                    let mut server =
                        UiServer::with_capabilities(input.as_slice(), &mut output, 1, cap);
                    for _ in 0..burst {
                        events.push(server.poll_command().expect("poll_command"));
                    }
                    pending = server.handler().pending();
                    counts = server.reject_counts();
                    closed = server.is_closed();
                }
                (events, counts, output, pending, closed)
            };
            let first = run();
            let second = run();
            assert_eq!(first.0, second.0, "events must be deterministic");
            assert_eq!(first.1, second.1, "counts must be deterministic");
            assert_eq!(first.2, second.2, "output frames must be deterministic");
            assert_eq!(first.3, cap);
            assert!(!first.4);
            assert_eq!(
                first.1,
                RejectCounts {
                    queue_full: extra as u64,
                    ..RejectCounts::default()
                }
            );
            for (index, event) in first.0.iter().enumerate() {
                let request_id = index as u32 + 1;
                if index < cap {
                    assert_eq!(*event, UiServerEvent::CommandAccepted { request_id });
                } else {
                    assert_eq!(
                        *event,
                        UiServerEvent::CommandRejected {
                            request_id,
                            code: E_QUEUE_FULL
                        }
                    );
                }
            }

            // One bounded response frame per poll: ack or MSG_ERROR(E_QUEUE_FULL).
            let mut reader: &[u8] = &first.2;
            let mut reasm = Reassembler::new();
            for index in 0..burst {
                let message =
                    read_message(&mut reader, &mut reasm).expect("bounded response frame");
                assert_eq!(message.request_id, index as u32 + 1);
                if index < cap {
                    assert_eq!(message.msg_type, MSG_SYNC_BATCH);
                    let (_, kind, payload) = parse_ui_envelope(&message.body).unwrap();
                    assert_eq!(kind, UI_KIND_COMMAND_ACK);
                    assert!(payload.is_empty());
                } else {
                    assert_eq!(message.msg_type, MSG_ERROR);
                    assert_eq!(message.body.as_slice(), &E_QUEUE_FULL.to_be_bytes());
                }
            }
            assert!(read_message(&mut reader, &mut reasm).is_err());
        }
    }
}

#[test]
fn view_model_publisher_saturation_is_bounded_and_deterministic() {
    for cap in 1..=4usize {
        let burst = cap + 16;
        let run = || -> (RejectCounts, Vec<u8>, usize) {
            let mut output = Vec::new();
            let counts;
            let peak;
            {
                let mut server =
                    UiServer::with_capabilities(Cursor::new(Vec::<u8>::new()), &mut output, cap, 1);
                let mut observed_peak = 0usize;
                for i in 0..burst {
                    let mut vm = ViewModel::new(Status::Online);
                    vm.push_line(format!("line {i}"), LineKind::System);
                    if i < cap {
                        assert_eq!(server.publish(vm), Ok(()));
                    } else {
                        assert_eq!(server.publish(vm), Err(UiIpcError::Backpressure));
                    }
                    let pending = server.publisher().pending();
                    assert_eq!(pending, (i + 1).min(cap));
                    assert!(pending <= cap);
                    observed_peak = observed_peak.max(pending);
                    assert!(!server.is_closed());
                }
                assert_eq!(
                    server.reject_counts(),
                    RejectCounts {
                        queue_full: (burst - cap) as u64,
                        ..RejectCounts::default()
                    }
                );
                assert_eq!(
                    server.publish_snapshot(None, None, None),
                    Err(UiIpcError::Backpressure)
                );
                counts = server.reject_counts();
                assert_eq!(
                    counts,
                    RejectCounts {
                        queue_full: (burst - cap + 1) as u64,
                        ..RejectCounts::default()
                    }
                );
                assert_eq!(server.flush_all_updates().unwrap(), cap);
                assert_eq!(server.publisher().pending(), 0);
                assert!(!server.flush_update().unwrap());
                peak = observed_peak;
            }
            (counts, output, peak)
        };
        let first = run();
        let second = run();
        assert_eq!(first.0, second.0, "counts must be deterministic");
        assert_eq!(first.1, second.1, "output frames must be deterministic");
        assert_eq!(first.2, cap);

        let mut reader: &[u8] = &first.1;
        let mut reasm = Reassembler::new();
        for index in 0..cap {
            let message = read_message(&mut reader, &mut reasm).unwrap();
            assert_eq!(message.msg_type, MSG_SYNC_BATCH);
            let (seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
            assert_eq!((seq, kind), (index as u64 + 1, UI_KIND_VIEW_MODEL));
            let vm = ViewModel::from_bounded_json_bytes(payload).unwrap();
            assert!(vm
                .transcript
                .iter()
                .any(|line| line.text == format!("line {index}")));
        }
        assert!(read_message(&mut reader, &mut reasm).is_err());
    }
}

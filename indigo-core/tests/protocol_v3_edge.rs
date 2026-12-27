//! Hostile/malformed/truncated/replayed protocol v3 edge cases driven through
//! the public framing API (no private test seams).
use std::io::{self, Cursor, Read};

use indigo_core::protocol::{
    encode_message, read_frame, read_message, validate_message, FrameHeader, ProtocolError,
    RawFrame, Reassembler, SendSeq, FLAG_FIN, HEADER_LEN, MAX_CHUNK_DATA, MAX_FRAME_PAYLOAD,
    MSG_PING, MSG_SYNC_BATCH, PROTOCOL_VERSION,
};
use zeroize::Zeroizing;

const UNKNOWN_MSG_TYPE: u8 = 0x42;

fn raw_frame(
    msg_type: u8,
    request_id: u32,
    flags: u8,
    seq: u16,
    total_len: u32,
    session_seq: u32,
    data: &[u8],
) -> Vec<u8> {
    let header = FrameHeader {
        version: PROTOCOL_VERSION,
        msg_type,
        flags,
        request_id,
        seq,
        total_len,
        session_seq,
    }
    .encode();
    let payload_len = HEADER_LEN + data.len();
    let mut out = Vec::with_capacity(4 + payload_len);
    out.extend_from_slice(&(payload_len as u32).to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}

fn sync_batch_body(extra: usize) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u64.to_be_bytes());
    body.extend_from_slice(&200u16.to_be_bytes());
    body.resize(10 + extra, b'x');
    body
}

#[test]
fn oversize_outer_length_rejected_before_payload_read() {
    struct HeaderOnly {
        data: [u8; 4],
        pos: usize,
    }
    impl Read for HeaderOnly {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Err(io::Error::other("unexpected payload read"));
            }
            let n = (self.data.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    for len in [MAX_FRAME_PAYLOAD + 1, u32::MAX as usize] {
        let mut reader = HeaderOnly {
            data: (len as u32).to_be_bytes(),
            pos: 0,
        };
        let err = read_frame(&mut reader).unwrap_err();
        assert_eq!(
            err,
            ProtocolError::FrameTooLarge {
                len,
                max: MAX_FRAME_PAYLOAD
            }
        );
        assert_eq!(
            reader.pos, 4,
            "must reject before reading/allocating payload"
        );
    }
}

#[test]
fn unknown_frame_kind_rejected_cleanly_without_buffering() {
    let wire = raw_frame(UNKNOWN_MSG_TYPE, 1, FLAG_FIN, 0, u32::MAX, 1, &[]);
    let err = read_frame(&mut Cursor::new(wire)).unwrap_err();
    assert_eq!(err, ProtocolError::UnknownMsgType(UNKNOWN_MSG_TYPE));

    let bad = RawFrame {
        header: FrameHeader {
            version: PROTOCOL_VERSION,
            msg_type: UNKNOWN_MSG_TYPE,
            flags: FLAG_FIN,
            request_id: 2,
            seq: 0,
            total_len: u32::MAX,
            session_seq: 1,
        },
        data: Zeroizing::new(Vec::new()),
    };
    let mut r = Reassembler::new();
    assert_eq!(
        r.push_frame(bad),
        Err(ProtocolError::UnknownMsgType(UNKNOWN_MSG_TYPE))
    );
    assert!(!r.is_reassembling());
    assert_eq!(r.buffered_len(), 0);
    assert_eq!(
        validate_message(UNKNOWN_MSG_TYPE, &[]),
        Err(ProtocolError::UnknownMsgType(UNKNOWN_MSG_TYPE))
    );

    // The rejected frame did not consume the session sequence or partial slot.
    let ping = raw_frame(MSG_PING, 3, FLAG_FIN, 0, 0, 1, &[]);
    let frame = read_frame(&mut Cursor::new(ping)).unwrap();
    let msg = r.push_frame(frame).unwrap().unwrap();
    assert_eq!((msg.msg_type, msg.request_id), (MSG_PING, 3));
}

#[test]
fn truncated_frames_and_mid_message_disconnect_fail_closed() {
    assert!(matches!(
        read_frame(&mut &[][..]),
        Err(ProtocolError::Io(_))
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(vec![0u8; 2])),
        Err(ProtocolError::Io(_))
    ));
    let mut short = 30u32.to_be_bytes().to_vec();
    short.extend_from_slice(&[0u8; 5]);
    assert!(matches!(
        read_frame(&mut Cursor::new(short)),
        Err(ProtocolError::Io(_))
    ));

    // A multi-chunk message that disconnects inside the second frame leaves a
    // partial buffer but no panic; reset recovers and the next session_seq
    // frame is still accepted.
    let mut send = SendSeq::new();
    let frames = encode_message(
        MSG_SYNC_BATCH,
        7,
        &mut send,
        &sync_batch_body(MAX_CHUNK_DATA - 9),
    )
    .unwrap();
    assert!(frames.len() >= 2);
    let mut wire = frames[0].as_slice().to_vec();
    wire.extend_from_slice(&frames[1][..4 + HEADER_LEN]);
    let mut reasm = Reassembler::new();
    let err = read_message(&mut &wire[..], &mut reasm).unwrap_err();
    assert!(matches!(err, ProtocolError::Io(_)));
    assert!(reasm.is_reassembling());
    assert!(reasm.buffered_len() > 0);
    reasm.reset();
    assert!(!reasm.is_reassembling());
    assert_eq!(reasm.buffered_len(), 0);

    let mut next = SendSeq::new();
    let _ = next.stamp().unwrap();
    let ping = encode_message(MSG_PING, 9, &mut next, &[])
        .unwrap()
        .remove(0)
        .to_vec();
    let msg = read_message(&mut Cursor::new(ping), &mut reasm).unwrap();
    assert_eq!((msg.msg_type, msg.request_id), (MSG_PING, 9));
}

#[test]
fn replayed_session_seq_mid_reassembly_resets_partial_and_preserves_counter() {
    let mut send = SendSeq::new();
    let frames = encode_message(
        MSG_SYNC_BATCH,
        5,
        &mut send,
        &sync_batch_body(MAX_CHUNK_DATA - 9),
    )
    .unwrap();
    assert!(frames.len() >= 2);
    let first = read_frame(&mut frames[0].as_slice()).unwrap();
    let mut r = Reassembler::new();
    assert!(r.push_frame(first.clone()).unwrap().is_none());
    assert!(r.is_reassembling());
    assert_eq!(
        r.push_frame(first),
        Err(ProtocolError::Replay { last: 1, got: 1 })
    );
    assert!(!r.is_reassembling());
    assert_eq!(r.buffered_len(), 0);

    let mut next = SendSeq::new();
    let _ = next.stamp().unwrap();
    let ping = encode_message(MSG_PING, 6, &mut next, &[])
        .unwrap()
        .remove(0)
        .to_vec();
    let msg = read_message(&mut Cursor::new(ping), &mut r).unwrap();
    assert_eq!((msg.msg_type, msg.request_id), (MSG_PING, 6));
}

#[test]
fn receiver_rejects_session_seq_after_u32_max_boundary() {
    let max_frame = raw_frame(MSG_PING, 21, FLAG_FIN, 0, 0, u32::MAX, &[]);
    let mut r = Reassembler::new();
    let frame = read_frame(&mut Cursor::new(max_frame)).unwrap();
    assert_eq!(frame.header.session_seq, u32::MAX);
    assert_eq!(r.push_frame(frame).unwrap().unwrap().request_id, 21);
    for stale in [0u32, 1, u32::MAX - 1, u32::MAX] {
        let wire = raw_frame(MSG_PING, 22, FLAG_FIN, 0, 0, stale, &[]);
        let frame = read_frame(&mut Cursor::new(wire)).unwrap();
        assert_eq!(
            r.push_frame(frame),
            Err(ProtocolError::Replay {
                last: u32::MAX,
                got: stale
            })
        );
        assert!(!r.is_reassembling());
    }
}

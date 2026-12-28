//! Deterministic PRNG/corpus property tests for the protocol v3 framing and
//! validation path, driven through the public crate API (zero new crates).
use std::io::Cursor;

use indigo_core::protocol::{
    encode_http_request_body, encode_message, read_frame, read_message, validate_message,
    FrameHeader, ProtocolError, Reassembler, SendSeq, HEADER_LEN, MAX_CHUNK_DATA,
    MAX_FRAME_PAYLOAD, MAX_NEXT_POS, MAX_RANGE_SPAN, MAX_SYNC_BATCH_BODY, MAX_SYNC_TIMEOUT_MS,
    MAX_TIMELINE_LIMIT, MAX_TO_DEVICE_LIMIT, METHOD_GET, METHOD_POST, METHOD_PUT, MSG_CANCEL,
    MSG_ERROR, MSG_HTTP_REQUEST, MSG_HTTP_RESPONSE, MSG_PING, MSG_PONG, MSG_SYNC_ACK,
    MSG_SYNC_BATCH, MSG_SYNC_START, MSG_SYNC_STARTED, MSG_SYNC_STOP,
};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        ((x.wrapping_mul(0x2545_F491_4F6C_DD1D)) >> 32) as u32
    }

    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0);
        (self.next_u32() as usize) % n
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u32() as u8).collect()
    }
}

fn printable(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| 0x21 + (rng.below(94) as u8)).collect()
}

const ALL_TYPES: &[u8] = &[
    MSG_HTTP_REQUEST,
    MSG_SYNC_START,
    MSG_SYNC_ACK,
    MSG_SYNC_STOP,
    MSG_PING,
    MSG_CANCEL,
    MSG_HTTP_RESPONSE,
    MSG_SYNC_STARTED,
    MSG_SYNC_BATCH,
    MSG_ERROR,
    MSG_PONG,
];

fn valid_body(rng: &mut Rng, msg_type: u8) -> Vec<u8> {
    match msg_type {
        MSG_PING | MSG_PONG | MSG_SYNC_STOP | MSG_SYNC_STARTED => Vec::new(),
        MSG_CANCEL => rng.bytes(4),
        MSG_ERROR => rng.bytes(2),
        MSG_SYNC_ACK => {
            let pos_len = rng.below(MAX_NEXT_POS + 1);
            let mut body = rng.bytes(8);
            body.extend_from_slice(&(pos_len as u16).to_be_bytes());
            body.extend_from_slice(&printable(rng, pos_len));
            body
        }
        MSG_SYNC_BATCH => {
            let extra = rng.below(300);
            let mut body = rng.bytes(10);
            body.resize(10 + extra, 0x5a);
            body
        }
        MSG_HTTP_RESPONSE => {
            let extra = rng.below(300);
            let mut body = rng.bytes(2);
            body.resize(2 + extra, 0x7e);
            body
        }
        MSG_HTTP_REQUEST => {
            let method = [METHOD_GET, METHOD_POST, METHOD_PUT][rng.below(3)];
            let path_len = 1 + rng.below(24);
            let path = format!("/{}", String::from_utf8(printable(rng, path_len)).unwrap());
            let auth = if rng.below(2) == 0 {
                Vec::new()
            } else {
                let token_len = 1 + rng.below(24);
                let mut grant = b"Bearer ".to_vec();
                grant.extend_from_slice(&printable(rng, token_len));
                grant
            };
            let payload_len = rng.below(300);
            let payload = rng.bytes(payload_len);
            encode_http_request_body(method, &path, &auth, &payload).unwrap()
        }
        MSG_SYNC_START => {
            let mut body = Vec::new();
            let room_count = rng.below(3);
            body.push(room_count as u8);
            for _ in 0..room_count {
                let id_len = 1 + rng.below(8);
                let id = printable(rng, id_len);
                body.extend_from_slice(&(id.len() as u16).to_be_bytes());
                body.extend_from_slice(&id);
                body.push(rng.below(MAX_TIMELINE_LIMIT as usize + 1) as u8);
            }
            let range_count = rng.below(3);
            body.push(range_count as u8);
            for _ in 0..range_count {
                let start = rng.below(1000) as u16;
                let end = start + 1 + rng.below(MAX_RANGE_SPAN as usize) as u16;
                body.extend_from_slice(&start.to_be_bytes());
                body.extend_from_slice(&end.to_be_bytes());
            }
            body.push(rng.below(MAX_TO_DEVICE_LIMIT as usize + 1) as u8);
            body.push(rng.below(MAX_TIMELINE_LIMIT as usize + 1) as u8);
            body.extend_from_slice(
                &(rng.below(MAX_SYNC_TIMEOUT_MS as usize + 1) as u16).to_be_bytes(),
            );
            let auth = if rng.below(2) == 0 {
                Vec::new()
            } else {
                let token_len = 1 + rng.below(24);
                let mut grant = b"Bearer ".to_vec();
                grant.extend_from_slice(&printable(rng, token_len));
                grant
            };
            body.extend_from_slice(&(auth.len() as u16).to_be_bytes());
            body.extend_from_slice(&auth);
            body
        }
        other => panic!("no generator for msg_type {other:#04x}"),
    }
}

#[test]
fn round_trip_valid_messages_across_chunk_boundaries_and_types() {
    // Sized to exercise single-frame, exact-chunk, and multi-frame paths.
    for extra in [
        0usize,
        1,
        MAX_CHUNK_DATA - 10 - 1,
        MAX_CHUNK_DATA - 10,
        MAX_CHUNK_DATA - 10 + 1,
        2 * MAX_CHUNK_DATA - 10,
    ] {
        let mut body = vec![0x5au8; 10];
        body.resize(10 + extra, 0x5a);
        let mut send = SendSeq::new();
        let frames = encode_message(MSG_SYNC_BATCH, 7, &mut send, &body).unwrap();
        let expected_frames = body.len().div_ceil(MAX_CHUNK_DATA);
        assert_eq!(frames.len(), expected_frames);
        let mut wire = Vec::new();
        let mut last_session_seq = 0u32;
        for (index, frame) in frames.iter().enumerate() {
            let payload_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
            assert!(payload_len <= MAX_FRAME_PAYLOAD);
            let mut header_bytes = [0u8; HEADER_LEN];
            header_bytes.copy_from_slice(&frame[4..4 + HEADER_LEN]);
            let header = FrameHeader::parse(&header_bytes).unwrap();
            assert_eq!(header.msg_type, MSG_SYNC_BATCH);
            assert_eq!(header.request_id, 7);
            assert_eq!(header.seq as usize, index);
            assert_eq!(header.is_fin(), index + 1 == frames.len());
            assert_eq!(header.total_len as usize, body.len());
            assert!(header.session_seq > last_session_seq);
            last_session_seq = header.session_seq;
            wire.extend_from_slice(frame);
        }
        let mut reasm = Reassembler::new();
        let mut cursor = Cursor::new(&wire);
        let message = read_message(&mut cursor, &mut reasm).unwrap();
        assert_eq!(message.msg_type, MSG_SYNC_BATCH);
        assert_eq!(message.request_id, 7);
        assert_eq!(message.body.as_slice(), body.as_slice());
        assert!(!reasm.is_reassembling());
        assert_eq!(reasm.buffered_len(), 0);
    }

    // Maximum-capped SYNC_BATCH body round-trips across the frame boundary.
    let max_body = vec![0x11u8; 10 + MAX_SYNC_BATCH_BODY];
    let mut send = SendSeq::new();
    let frames = encode_message(MSG_SYNC_BATCH, 99, &mut send, &max_body).unwrap();
    let mut wire = Vec::new();
    for frame in &frames {
        wire.extend_from_slice(frame);
    }
    let mut reasm = Reassembler::new();
    let message = read_message(&mut Cursor::new(&wire), &mut reasm).unwrap();
    assert_eq!(message.body.as_slice(), max_body.as_slice());

    // Deterministic random valid messages of every type in one stream.
    let mut rng = Rng::new(0xC0FFEE);
    let mut send = SendSeq::new();
    let mut expected = Vec::new();
    let mut wire = Vec::new();
    for _ in 0..96u32 {
        let msg_type = ALL_TYPES[rng.below(ALL_TYPES.len())];
        let body = valid_body(&mut rng, msg_type);
        let request_id = rng.next_u32();
        let frames = encode_message(msg_type, request_id, &mut send, &body).unwrap();
        for frame in &frames {
            let payload_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
            assert!(payload_len <= MAX_FRAME_PAYLOAD);
            wire.extend_from_slice(frame);
        }
        expected.push((msg_type, request_id, body));
    }
    let mut reasm = Reassembler::new();
    let mut cursor = Cursor::new(&wire);
    for (msg_type, request_id, body) in expected {
        let message = read_message(&mut cursor, &mut reasm).unwrap();
        assert_eq!(message.msg_type, msg_type);
        assert_eq!(message.request_id, request_id);
        assert_eq!(message.body.as_slice(), body.as_slice());
        validate_message(message.msg_type, &message.body).unwrap();
    }
    assert!(!reasm.is_reassembling());
    assert!(matches!(
        read_message(&mut cursor, &mut reasm),
        Err(ProtocolError::Io(_))
    ));
}

#[test]
fn replayed_or_decreasing_session_sequences_are_always_rejected() {
    // Sender sequence numbers are strictly monotonic.
    let mut send = SendSeq::new();
    let mut previous = 0u32;
    for expected in 1..=256u32 {
        let stamped = send.stamp().unwrap();
        assert_eq!(stamped, expected);
        assert!(stamped > previous);
        previous = stamped;
    }

    let mut rng = Rng::new(0x5EED);
    for case in 0..32u32 {
        let msg_type = ALL_TYPES[rng.below(ALL_TYPES.len())];
        let body = valid_body(&mut rng, msg_type);
        let mut send = SendSeq::new();
        let frames = encode_message(msg_type, case + 1, &mut send, &body).unwrap();
        let mut wire = Vec::new();
        for frame in &frames {
            wire.extend_from_slice(frame);
        }
        let last = frames.len() as u32;
        let mut reasm = Reassembler::new();
        let message = read_message(&mut Cursor::new(&wire), &mut reasm).unwrap();
        assert_eq!(message.msg_type, msg_type);
        assert_eq!(message.request_id, case + 1);
        assert_eq!(message.body.as_slice(), body.as_slice());

        // Replaying the exact same frame stream is rejected.
        assert!(matches!(
            read_message(&mut Cursor::new(&wire), &mut reasm),
            Err(ProtocolError::Replay { .. })
        ));
        // Every equal-or-lower session_seq is rejected without advancing the
        // receiver's replay counter or keeping a partial buffer.
        for stale in 0..=last {
            let mut frame = read_frame(&mut Cursor::new(frames[0].as_slice())).unwrap();
            frame.header.session_seq = stale;
            assert_eq!(
                reasm.push_frame(frame),
                Err(ProtocolError::Replay { last, got: stale })
            );
            assert!(!reasm.is_reassembling());
            assert_eq!(reasm.buffered_len(), 0);
        }

        // A strictly newer frame is accepted after the rejections.
        let mut next_frame = encode_message(MSG_PING, 77, &mut SendSeq::new(), &[])
            .unwrap()
            .remove(0)
            .to_vec();
        next_frame[20..24].copy_from_slice(&(last + 1).to_be_bytes());
        let accepted = read_message(&mut Cursor::new(&next_frame), &mut reasm).unwrap();
        assert_eq!(accepted.msg_type, MSG_PING);
        assert_eq!(accepted.request_id, 77);
    }
}

#[test]
fn arbitrary_and_mutated_byte_slices_never_panic() {
    let mut rng = Rng::new(0xA11CE);
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    corpus.push(Vec::new());
    corpus.push(vec![0u8; 3]);
    for length in [
        0u32,
        1,
        19,
        20,
        21,
        MAX_FRAME_PAYLOAD as u32,
        MAX_FRAME_PAYLOAD as u32 + 1,
        u32::MAX,
    ] {
        corpus.push(length.to_be_bytes().to_vec());
        let mut padded = length.to_be_bytes().to_vec();
        padded.extend_from_slice(&[0xaa; 32]);
        corpus.push(padded);
    }

    // Mutations and truncations of valid single- and multi-frame messages.
    let mut send = SendSeq::new();
    let seeds = [
        encode_message(MSG_PING, 1, &mut send, &[]).unwrap(),
        encode_message(MSG_SYNC_BATCH, 2, &mut send, &[0x22; 10]).unwrap(),
        encode_message(
            MSG_SYNC_BATCH,
            3,
            &mut send,
            &vec![0x33; 10 + MAX_CHUNK_DATA],
        )
        .unwrap(),
    ];
    for frames in seeds {
        let mut wire = Vec::new();
        for frame in &frames {
            wire.extend_from_slice(frame);
        }
        corpus.push(wire.clone());
        for take in (0..wire.len()).step_by(7) {
            corpus.push(wire[..take].to_vec());
        }
        for _ in 0..32 {
            let mut mutated = wire.clone();
            let index = rng.below(mutated.len());
            mutated[index] ^= 1u8 << (rng.below(8) as u8);
            corpus.push(mutated);
        }
    }

    // Random arbitrary slices, plus length-prefixed payloads.
    for _ in 0..512 {
        let len = rng.below(1024);
        corpus.push(rng.bytes(len));
    }
    for _ in 0..128 {
        let mut data = rng.next_u32().to_be_bytes().to_vec();
        let tail_len = rng.below(256);
        data.extend_from_slice(&rng.bytes(tail_len));
        corpus.push(data);
    }

    for slice in &corpus {
        let mut frame_cursor = Cursor::new(slice.as_slice());
        let _ = read_frame(&mut frame_cursor);
        if slice.len() >= HEADER_LEN {
            let mut header_bytes = [0u8; HEADER_LEN];
            header_bytes.copy_from_slice(&slice[..HEADER_LEN]);
            let _ = FrameHeader::parse(&header_bytes);
        }
        if let Some(first) = slice.first() {
            let _ = validate_message(*first, &slice[1..]);
        }
        let mut reasm = Reassembler::new();
        let result = read_message(&mut Cursor::new(slice.as_slice()), &mut reasm);
        if let Ok(message) = result {
            validate_message(message.msg_type, &message.body)
                .expect("decoded messages must pass strict validation");
        }
        reasm.reset();
        assert!(!reasm.is_reassembling());
        assert_eq!(reasm.buffered_len(), 0);
    }
}

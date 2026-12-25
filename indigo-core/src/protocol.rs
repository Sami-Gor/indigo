//! Indigo IPC protocol v3 (Stage 2) — framing, chunking, strict validation.
//!
//! This file is kept byte-identical in `indigo-core` and `indigo-net`; the two
//! crates independently compile and unit-test the same implementation.
//!
//! Wire frame (every frame):
//!   outer_len u32 BE (= length of the frame payload below, <= MAX_FRAME_PAYLOAD)
//!   header (20 bytes):
//!     version u8 = 3 | msg_type u8 | flags u8 (bit0 = FIN) | reserved u8 = 0
//!     request_id u32 BE | seq u16 BE | reserved2 u16 = 0 | total_len u32 BE
//!     session_seq u32 BE
//!   body[outer_len - 20], at most MAX_CHUNK_DATA bytes.
//!
//! `seq` is the chunk index within one message: it starts at 0 and increments
//! by one per frame; every chunk except the last is exactly MAX_CHUNK_DATA
//! bytes; FIN is set on the last frame and only there. Zero-length bodies are
//! one frame with seq=0, FIN=1, total_len=0.
//!
//! `session_seq` is a per-session, per-direction monotonic frame sequence: the
//! sender stamps every frame with the next value (increment by 1, never
//! reused) and the receiver tracks the last accepted value; a frame whose
//! `session_seq` is not strictly greater than the last accepted one is a
//! replay and is rejected without advancing the receiver's counter. This is a
//! protocol change (v2 -> v3, 16-byte header -> 20-byte header).
//!
//! Receiver rules (all enforced before allocating a message buffer):
//!   - outer length > MAX_FRAME_PAYLOAD rejected before allocation;
//!   - version != 3, unknown msg_type, unknown flag bits, non-zero reserved
//!     bytes, total_len > cap(msg_type) rejected;
//!   - session_seq <= last accepted session_seq rejected as a replay;
//!   - seq must equal the expected next sequence number (0 for a new message);
//!   - a frame while a message is being reassembled must carry the same
//!     msg_type, request_id and total_len;
//!   - non-FIN chunks must be exactly MAX_CHUNK_DATA bytes and strictly before
//!     total_len; the FIN chunk must end exactly at total_len;
//!   - zero-length bodies must be a single FIN frame with no data;
//!   - after reassembly the body is validated against the message type's
//!     bounded field layout.
#![forbid(unsafe_code)]
use std::fmt;
use std::io::{self, Read, Write};

use zeroize::{Zeroize, Zeroizing};

pub const PROTOCOL_VERSION: u8 = 3;

pub const HEADER_LEN: usize = 20;
pub const FLAG_FIN: u8 = 0x01;
/// Maximum frame payload (header + chunk). Kept below the VioletOS IPC
/// loopback per-direction bound so a single frame fits in the kernel queue.
pub const MAX_FRAME_PAYLOAD: usize = 16_384;
/// Maximum chunk data bytes in one frame.
pub const MAX_CHUNK_DATA: usize = MAX_FRAME_PAYLOAD - HEADER_LEN; // 16,368

pub const MAX_HTTP_REQUEST_BODY: usize = 65_536;
pub const MAX_HTTP_RESPONSE_BODY: usize = 262_144;
pub const MAX_SYNC_BATCH_BODY: usize = 262_144;
pub const MAX_INFLIGHT_REQUESTS: usize = 8;
pub const MAX_QUEUED_SYNC_BATCHES: usize = 2;
pub const MAX_IPC_RX_QUEUE_BYTES: usize = 1_048_576;
pub const MAX_PATH: usize = 256;
pub const MAX_TOKEN: usize = 1_024;
pub const MAX_NEXT_POS: usize = 1_024;
pub const MAX_ROOM_ID: usize = 255;
pub const MAX_ROOM_IDS: usize = 8;
pub const MAX_LIST_RANGES: usize = 4;
pub const MAX_RANGE_SPAN: u16 = 8;
pub const MAX_TIMELINE_LIMIT: u8 = 8;
pub const MAX_TO_DEVICE_LIMIT: u8 = 16;
pub const MAX_SYNC_TIMEOUT_MS: u16 = 5_000;
pub const MAX_IDENTITY_LINE: usize = 128;

/// Sender-side per-session monotonic frame sequence counter. The first value
/// handed out is 1 and every call increments by 1; values are never reused.
#[derive(Debug, Default)]
pub struct SendSeq {
    next: u32,
}

impl SendSeq {
    pub fn new() -> Self {
        SendSeq { next: 0 }
    }

    /// Stamp the next frame: its `session_seq` (1, 2, 3, ...). Overflow fails
    /// closed.
    pub fn stamp(&mut self) -> Result<u32, ProtocolError> {
        self.next = self.next.checked_add(1).ok_or(ProtocolError::SeqOverflow)?;
        Ok(self.next)
    }
}

/// Test-only seam for the overflow boundary. The counter stays private and
/// this exists only for the crate's own tests: no Cargo feature, no public or
/// release surface.
#[cfg(test)]
impl SendSeq {
    pub(crate) fn from_raw_for_test(seq: u32) -> Self {
        Self { next: seq }
    }

    pub(crate) fn raw(&self) -> u32 {
        self.next
    }
}

// Core -> net message types.
pub const MSG_HTTP_REQUEST: u8 = 0x10;
pub const MSG_SYNC_START: u8 = 0x11;
pub const MSG_SYNC_ACK: u8 = 0x12;
pub const MSG_SYNC_STOP: u8 = 0x13;
pub const MSG_PING: u8 = 0x14;
pub const MSG_CANCEL: u8 = 0x15;
// Net -> core message types.
pub const MSG_HTTP_RESPONSE: u8 = 0x20;
pub const MSG_SYNC_STARTED: u8 = 0x21;
pub const MSG_SYNC_BATCH: u8 = 0x22;
pub const MSG_ERROR: u8 = 0x23;
pub const MSG_PONG: u8 = 0x24;

pub const METHOD_GET: u8 = 1;
pub const METHOD_POST: u8 = 2;
pub const METHOD_PUT: u8 = 3;

// Stable numeric error codes (never carry upstream text).
pub const E_PROTOCOL: u16 = 1;
pub const E_FRAME_TOO_LARGE: u16 = 2;
pub const E_PATH_NOT_ALLOWED: u16 = 3;
pub const E_EGRESS_BLOCKED: u16 = 4;
pub const E_DNS: u16 = 5;
pub const E_CONNECT: u16 = 6;
pub const E_TLS: u16 = 7;
pub const E_HTTP: u16 = 8;
pub const E_REDIRECT: u16 = 9;
pub const E_RESPONSE_TOO_LARGE: u16 = 10;
pub const E_QUEUE_FULL: u16 = 11;
pub const E_BUSY: u16 = 12;
pub const E_SYNC_STATE: u16 = 13;
pub const E_AUTH_REQUIRED: u16 = 14;
pub const E_TIMEOUT: u16 = 15;

/// Maximum reassembled body length for a message type, or `None` for an
/// unknown type. Checked against `total_len` before any allocation.
pub fn max_body_len(msg_type: u8) -> Option<usize> {
    Some(match msg_type {
        // method(1) + auth_len(2) + path_len(2) + path + auth + body
        MSG_HTTP_REQUEST => 5 + MAX_PATH + MAX_TOKEN + MAX_HTTP_REQUEST_BODY,
        // bounded SYNC_START config with up to 8 rooms / 4 ranges / auth
        MSG_SYNC_START => 4_096,
        // batch_id(8) + next_pos_len(2) + next_pos
        MSG_SYNC_ACK => 8 + 2 + MAX_NEXT_POS,
        MSG_SYNC_STOP => 0,
        MSG_PING => 0,
        // target_id(4)
        MSG_CANCEL => 4,
        // status(2) + body
        MSG_HTTP_RESPONSE => 2 + MAX_HTTP_RESPONSE_BODY,
        MSG_SYNC_STARTED => 0,
        // batch_id(8) + status(2) + body
        MSG_SYNC_BATCH => 8 + 2 + MAX_SYNC_BATCH_BODY,
        // code(2)
        MSG_ERROR => 2,
        MSG_PONG => 0,
        _ => return None,
    })
}

/// Protocol error. Carries only static reasons, sizes and already-validated
/// fixed fields; never message bodies, tokens, keys or upstream text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Io(String),
    FrameTooLarge { len: usize, max: usize },
    Version(u8),
    UnknownMsgType(u8),
    BadFlags(u8),
    ReservedNonZero,
    TotalLenTooLarge { msg_type: u8, len: usize, max: usize },
    SeqMismatch { expected: u16, got: u16 },
    /// Replayed or stale frame: `session_seq` did not advance.
    Replay { last: u32, got: u32 },
    SeqOverflow,
    LengthMismatch,
    ZeroLengthMisuse,
    MessageMismatch,
    Malformed(&'static str),
    AllocationRefused,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Io(e) => write!(f, "io error: {e}"),
            ProtocolError::FrameTooLarge { len, max } => {
                write!(f, "frame length {len} exceeds cap {max}")
            }
            ProtocolError::Version(v) => write!(f, "unsupported protocol version {v}"),
            ProtocolError::UnknownMsgType(t) => write!(f, "unknown message type {t:#04x}"),
            ProtocolError::BadFlags(fl) => write!(f, "bad frame flags {fl:#04x}"),
            ProtocolError::ReservedNonZero => write!(f, "non-zero reserved header field"),
            ProtocolError::TotalLenTooLarge { msg_type, len, max } => {
                write!(f, "total_len {len} for msg_type {msg_type:#04x} exceeds cap {max}")
            }
            ProtocolError::SeqMismatch { expected, got } => {
                write!(f, "sequence mismatch: expected {expected}, got {got}")
            }
            ProtocolError::Replay { last, got } => {
                write!(f, "replayed frame: session_seq {got} is not above last accepted {last}")
            }
            ProtocolError::SeqOverflow => write!(f, "sequence number overflow"),
            ProtocolError::LengthMismatch => write!(f, "frame length does not match total_len"),
            ProtocolError::ZeroLengthMisuse => write!(f, "malformed zero-length message"),
            ProtocolError::MessageMismatch => {
                write!(f, "mid-reassembly msg_type/request_id mismatch")
            }
            ProtocolError::Malformed(why) => write!(f, "malformed message: {why}"),
            ProtocolError::AllocationRefused => write!(f, "message allocation refused"),
        }
    }
}

impl From<io::Error> for ProtocolError {
    fn from(e: io::Error) -> Self {
        ProtocolError::Io(e.to_string())
    }
}

/// Parsed 20-byte frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub msg_type: u8,
    pub flags: u8,
    pub request_id: u32,
    pub seq: u16,
    pub total_len: u32,
    /// Per-session monotonic frame sequence (replay protection).
    pub session_seq: u32,
}

impl FrameHeader {
    pub fn is_fin(&self) -> bool {
        self.flags & FLAG_FIN != 0
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0] = self.version;
        h[1] = self.msg_type;
        h[2] = self.flags;
        h[3] = 0;
        h[4..8].copy_from_slice(&self.request_id.to_be_bytes());
        h[8..10].copy_from_slice(&self.seq.to_be_bytes());
        h[10..12].copy_from_slice(&[0, 0]);
        h[12..16].copy_from_slice(&self.total_len.to_be_bytes());
        h[16..20].copy_from_slice(&self.session_seq.to_be_bytes());
        h
    }

    /// Validate version, message type, flags, reserved bytes and the
    /// `total_len` cap for the message type. No allocation happens here.
    pub fn parse(buf: &[u8; HEADER_LEN]) -> Result<Self, ProtocolError> {
        let version = buf[0];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::Version(version));
        }
        let msg_type = buf[1];
        let cap = max_body_len(msg_type).ok_or(ProtocolError::UnknownMsgType(msg_type))?;
        let flags = buf[2];
        if flags & !FLAG_FIN != 0 {
            return Err(ProtocolError::BadFlags(flags));
        }
        if buf[3] != 0 || buf[10] != 0 || buf[11] != 0 {
            return Err(ProtocolError::ReservedNonZero);
        }
        let request_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let seq = u16::from_be_bytes([buf[8], buf[9]]);
        let total_len = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let session_seq = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let total = total_len as usize;
        if total > cap {
            return Err(ProtocolError::TotalLenTooLarge { msg_type, len: total, max: cap });
        }
        Ok(FrameHeader { version, msg_type, flags, request_id, seq, total_len, session_seq })
    }
}

/// One validated wire frame (header + chunk data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub header: FrameHeader,
    pub data: Zeroizing<Vec<u8>>,
}

/// A fully reassembled, payload-validated message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub msg_type: u8,
    pub request_id: u32,
    pub body: Zeroizing<Vec<u8>>,
}

/// Read and validate one wire frame. The announced outer length is checked
/// against `MAX_FRAME_PAYLOAD` before any buffer is allocated; the header and
/// its `total_len` cap are validated before the chunk is retained.
pub fn read_frame<R: Read>(r: &mut R) -> Result<RawFrame, ProtocolError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len > MAX_FRAME_PAYLOAD {
        return Err(ProtocolError::FrameTooLarge { len: frame_len, max: MAX_FRAME_PAYLOAD });
    }
    if frame_len < HEADER_LEN {
        return Err(ProtocolError::Malformed("frame shorter than header"));
    }
    let mut payload = Zeroizing::new(Vec::new());
    payload
        .try_reserve_exact(frame_len)
        .map_err(|_| ProtocolError::AllocationRefused)?;
    payload.resize(frame_len, 0);
    r.read_exact(&mut payload)?;
    let mut hdr_bytes = [0u8; HEADER_LEN];
    hdr_bytes.copy_from_slice(&payload[..HEADER_LEN]);
    let header = FrameHeader::parse(&hdr_bytes)?;
    let data = Zeroizing::new(payload[HEADER_LEN..].to_vec());
    Ok(RawFrame { header, data })
}

/// Encode a message body into complete wire frames (4-byte outer length +
/// 20-byte header + chunk). Every frame is at most `MAX_FRAME_PAYLOAD` bytes
/// of payload. The message type's cap and payload layout are validated.
/// `session` stamps every frame with the next per-session sequence number.
pub fn encode_message(
    msg_type: u8,
    request_id: u32,
    session: &mut SendSeq,
    body: &[u8],
) -> Result<Vec<Zeroizing<Vec<u8>>>, ProtocolError> {
    let cap = max_body_len(msg_type).ok_or(ProtocolError::UnknownMsgType(msg_type))?;
    if body.len() > cap {
        return Err(ProtocolError::TotalLenTooLarge { msg_type, len: body.len(), max: cap });
    }
    validate_message(msg_type, body)?;
    let total = body.len();
    let total_len = u32::try_from(total).map_err(|_| ProtocolError::AllocationRefused)?;
    let mut frames = Vec::new();
    if total == 0 {
        let header = FrameHeader {
            version: PROTOCOL_VERSION,
            msg_type,
            flags: FLAG_FIN,
            request_id,
            seq: 0,
            total_len: 0,
            session_seq: session.stamp()?,
        };
        let mut frame = Zeroizing::new(Vec::with_capacity(4 + HEADER_LEN));
        frame.extend_from_slice(&(HEADER_LEN as u32).to_be_bytes());
        frame.extend_from_slice(&header.encode());
        frames.push(frame);
        return Ok(frames);
    }
    let mut seq: u16 = 0;
    let mut offset = 0usize;
    while offset < total {
        let end = (offset + MAX_CHUNK_DATA).min(total);
        let chunk = &body[offset..end];
        let fin = end == total;
        let payload_len = HEADER_LEN + chunk.len();
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(ProtocolError::FrameTooLarge {
                len: payload_len,
                max: MAX_FRAME_PAYLOAD,
            });
        }
        let header = FrameHeader {
            version: PROTOCOL_VERSION,
            msg_type,
            flags: if fin { FLAG_FIN } else { 0 },
            request_id,
            seq,
            total_len,
            session_seq: session.stamp()?,
        };
        let mut frame = Zeroizing::new(Vec::new());
        frame
            .try_reserve_exact(4 + payload_len)
            .map_err(|_| ProtocolError::AllocationRefused)?;
        frame.extend_from_slice(&(payload_len as u32).to_be_bytes());
        frame.extend_from_slice(&header.encode());
        frame.extend_from_slice(chunk);
        frames.push(frame);
        offset = end;
        if !fin {
            seq = seq.checked_add(1).ok_or(ProtocolError::SeqOverflow)?;
        }
    }
    Ok(frames)
}

/// Encode and write one message as consecutive frames. The caller must hold
/// the single per-direction writer lock for the whole call so frames of two
/// messages never interleave. Frame buffers are `Zeroizing` and are wiped when
/// this function returns, including on write/flush errors.
pub fn write_message<W: Write>(
    w: &mut W,
    session: &mut SendSeq,
    msg_type: u8,
    request_id: u32,
    body: &[u8],
) -> Result<usize, ProtocolError> {
    let frames = encode_message(msg_type, request_id, session, body)?;
    for frame in &frames {
        w.write_all(frame)?;
    }
    w.flush()?;
    Ok(frames.len())
}

#[derive(Debug)]
struct Partial {
    msg_type: u8,
    request_id: u32,
    total_len: usize,
    next_seq: u16,
    buf: Zeroizing<Vec<u8>>,
}

/// Single-message-at-a-time reassembler for one direction of the IPC stream.
/// Enforces strict framing rules and validates the reassembled payload
/// layout before returning a `Message`. Any error clears the partial state.
#[derive(Debug, Default)]
pub struct Reassembler {
    partial: Option<Partial>,
    /// Last accepted frame `session_seq` for this session and direction;
    /// `None` before the first frame. A frame with `session_seq` not strictly
    /// above this value is a replay and is rejected.
    last_session_seq: Option<u32>,
    /// Test-only: the last partial buffer discarded by `reset`, moved here
    /// after it was wiped, so tests can observe the wipe without reading freed
    /// memory. Never present in non-test builds.
    #[cfg(test)]
    last_reset_buf: Option<Zeroizing<Vec<u8>>>,
}

impl Reassembler {
    pub fn new() -> Self {
        Reassembler {
            partial: None,
            last_session_seq: None,
            #[cfg(test)]
            last_reset_buf: None,
        }
    }

    pub fn is_reassembling(&self) -> bool {
        self.partial.is_some()
    }

    /// Bytes buffered for a partially reassembled message (for bounds tests;
    /// never exposes contents).
    pub fn buffered_len(&self) -> usize {
        self.partial.as_ref().map_or(0, |p| p.buf.len())
    }

    pub fn reset(&mut self) {
        if let Some(mut p) = self.partial.take() {
            // Wipe the buffered plaintext in place (length preserved) before
            // the buffer is released; the Zeroizing drop wipe then follows.
            wipe_in_place(&mut p.buf);
            #[cfg(test)]
            {
                self.last_reset_buf = Some(core::mem::take(&mut p.buf));
            }
        }
    }

    /// Test-only: bytes buffered in the current partial message.
    #[cfg(test)]
    pub(crate) fn partial_buf_for_test(&self) -> Option<&[u8]> {
        self.partial.as_ref().map(|p| p.buf.as_slice())
    }

    /// Test-only: the wiped buffer discarded by the last `reset`.
    #[cfg(test)]
    pub(crate) fn last_reset_buf_for_test(&self) -> Option<&[u8]> {
        self.last_reset_buf.as_deref().map(|b| b.as_slice())
    }

    /// Push one validated frame. Returns `Ok(Some(message))` when a message
    /// completes, `Ok(None)` when more chunks are needed. On error the
    /// reassembler is reset and no partial buffer is kept.
    pub fn push_frame(&mut self, frame: RawFrame) -> Result<Option<Message>, ProtocolError> {
        let frame_seq = frame.header.session_seq;
        let result = self.push_inner(frame);
        match &result {
            Ok(_) => self.last_session_seq = Some(frame_seq),
            Err(_) => {
                // Error path: wipe the partial plaintext before releasing it.
                // The replay counter is not advanced on a rejected frame.
                if let Some(p) = self.partial.as_mut() {
                    wipe_in_place(&mut p.buf);
                }
                self.partial = None;
            }
        }
        result
    }

    fn push_inner(&mut self, frame: RawFrame) -> Result<Option<Message>, ProtocolError> {
        let h = frame.header;
        if let Some(last) = self.last_session_seq {
            if h.session_seq <= last {
                return Err(ProtocolError::Replay { last, got: h.session_seq });
            }
        }
        let cap = max_body_len(h.msg_type).ok_or(ProtocolError::UnknownMsgType(h.msg_type))?;
        let total_len = h.total_len as usize;
        if total_len > cap {
            return Err(ProtocolError::TotalLenTooLarge {
                msg_type: h.msg_type,
                len: total_len,
                max: cap,
            });
        }
        let data_len = frame.data.len();

        if let Some(p) = &self.partial {
            if p.msg_type != h.msg_type || p.request_id != h.request_id {
                return Err(ProtocolError::MessageMismatch);
            }
            if p.total_len != total_len {
                return Err(ProtocolError::LengthMismatch);
            }
            if h.seq != p.next_seq {
                return Err(ProtocolError::SeqMismatch { expected: p.next_seq, got: h.seq });
            }
        } else if h.seq != 0 {
            return Err(ProtocolError::SeqMismatch { expected: 0, got: h.seq });
        }

        // Zero-length messages: exactly one FIN frame with no data.
        if total_len == 0 {
            if !h.is_fin() || data_len != 0 || h.seq != 0 {
                return Err(ProtocolError::ZeroLengthMisuse);
            }
            validate_message(h.msg_type, &[])?;
            return Ok(Some(Message {
                msg_type: h.msg_type,
                request_id: h.request_id,
                body: Zeroizing::new(Vec::new()),
            }));
        }

        let offset = (h.seq as usize)
            .checked_mul(MAX_CHUNK_DATA)
            .ok_or(ProtocolError::SeqOverflow)?;
        if offset > total_len {
            return Err(ProtocolError::LengthMismatch);
        }
        let remaining = total_len - offset;
        if h.is_fin() {
            if data_len != remaining {
                return Err(ProtocolError::LengthMismatch);
            }
        } else {
            if data_len == 0 {
                return Err(ProtocolError::ZeroLengthMisuse);
            }
            if data_len != MAX_CHUNK_DATA || data_len >= remaining {
                return Err(ProtocolError::LengthMismatch);
            }
        }

        // Bounds and chunk shape are validated before the message buffer is
        // allocated; allocation is bounded by cap(msg_type).
        if self.partial.is_none() {
            let mut buf = Zeroizing::new(Vec::new());
            buf.try_reserve_exact(total_len).map_err(|_| ProtocolError::AllocationRefused)?;
            self.partial = Some(Partial {
                msg_type: h.msg_type,
                request_id: h.request_id,
                total_len,
                next_seq: 0,
                buf,
            });
        }
        let p = self.partial.as_mut().expect("partial created above");
        if offset != p.buf.len() {
            return Err(ProtocolError::LengthMismatch);
        }
        p.buf.extend_from_slice(&frame.data);

        if h.is_fin() {
            if p.buf.len() != total_len {
                return Err(ProtocolError::LengthMismatch);
            }
            let done = self.partial.take().expect("partial present");
            validate_message(done.msg_type, &done.buf)?;
            return Ok(Some(Message {
                msg_type: done.msg_type,
                request_id: done.request_id,
                body: done.buf,
            }));
        }
        let next = h.seq.checked_add(1).ok_or(ProtocolError::SeqOverflow)?;
        let p = self.partial.as_mut().expect("partial still present");
        p.next_seq = next;
        Ok(None)
    }
}

/// Read frames until one complete message is reassembled.
pub fn read_message<R: Read>(
    reader: &mut R,
    reassembler: &mut Reassembler,
) -> Result<Message, ProtocolError> {
    loop {
        let frame = read_frame(reader)?;
        if let Some(msg) = reassembler.push_frame(frame)? {
            return Ok(msg);
        }
    }
}

/// Overwrite every byte of `buf` with zero without changing its length, so
/// the wipe is observable before the allocation is released.
fn wipe_in_place(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        b.zeroize();
    }
}

/// Strictly validate a reassembled (or outgoing) message body against the
/// bounded layout of its message type.
pub fn validate_message(msg_type: u8, body: &[u8]) -> Result<(), ProtocolError> {
    let cap = max_body_len(msg_type).ok_or(ProtocolError::UnknownMsgType(msg_type))?;
    if body.len() > cap {
        return Err(ProtocolError::TotalLenTooLarge { msg_type, len: body.len(), max: cap });
    }
    match msg_type {
        MSG_PING | MSG_PONG | MSG_SYNC_STOP | MSG_SYNC_STARTED => {
            if body.is_empty() {
                Ok(())
            } else {
                Err(ProtocolError::Malformed("empty message has a body"))
            }
        }
        MSG_CANCEL => {
            if body.len() == 4 {
                Ok(())
            } else {
                Err(ProtocolError::Malformed("CANCEL length"))
            }
        }
        MSG_ERROR => {
            if body.len() == 2 {
                Ok(())
            } else {
                Err(ProtocolError::Malformed("ERROR length"))
            }
        }
        MSG_SYNC_ACK => {
            if body.len() < 10 {
                return Err(ProtocolError::Malformed("SYNC_ACK shorter than header"));
            }
            let pos_len = u16::from_be_bytes([body[8], body[9]]) as usize;
            if pos_len > MAX_NEXT_POS {
                return Err(ProtocolError::Malformed("SYNC_ACK next_pos too long"));
            }
            if body.len() != 10 + pos_len {
                return Err(ProtocolError::Malformed("SYNC_ACK length mismatch"));
            }
            if !is_printable_ascii(&body[10..]) {
                return Err(ProtocolError::Malformed("SYNC_ACK next_pos syntax"));
            }
            Ok(())
        }
        MSG_SYNC_BATCH => {
            if body.len() < 10 {
                return Err(ProtocolError::Malformed("SYNC_BATCH shorter than header"));
            }
            if body.len() - 10 > MAX_SYNC_BATCH_BODY {
                return Err(ProtocolError::Malformed("SYNC_BATCH body too large"));
            }
            Ok(())
        }
        MSG_HTTP_RESPONSE => {
            if body.len() < 2 {
                return Err(ProtocolError::Malformed("HTTP_RESPONSE shorter than header"));
            }
            if body.len() - 2 > MAX_HTTP_RESPONSE_BODY {
                return Err(ProtocolError::Malformed("HTTP_RESPONSE body too large"));
            }
            Ok(())
        }
        MSG_HTTP_REQUEST => {
            if body.len() < 5 {
                return Err(ProtocolError::Malformed("HTTP_REQUEST shorter than header"));
            }
            let method = body[0];
            if !matches!(method, METHOD_GET | METHOD_POST | METHOD_PUT) {
                return Err(ProtocolError::Malformed("HTTP_REQUEST method"));
            }
            let auth_len = u16::from_be_bytes([body[1], body[2]]) as usize;
            let path_len = u16::from_be_bytes([body[3], body[4]]) as usize;
            if auth_len > MAX_TOKEN {
                return Err(ProtocolError::Malformed("HTTP_REQUEST auth too long"));
            }
            if path_len == 0 || path_len > MAX_PATH {
                return Err(ProtocolError::Malformed("HTTP_REQUEST path length"));
            }
            let fixed = 5 + auth_len + path_len;
            if body.len() < fixed {
                return Err(ProtocolError::Malformed("HTTP_REQUEST truncated"));
            }
            let path = &body[5..5 + path_len];
            let auth = &body[5 + path_len..fixed];
            let payload = &body[fixed..];
            if payload.len() > MAX_HTTP_REQUEST_BODY {
                return Err(ProtocolError::Malformed("HTTP_REQUEST body too large"));
            }
            if path[0] != b'/' || !is_printable_ascii(path) {
                return Err(ProtocolError::Malformed("HTTP_REQUEST path syntax"));
            }
            validate_auth_grant(auth)?;
            Ok(())
        }
        MSG_SYNC_START => validate_sync_start(body),
        _ => Err(ProtocolError::UnknownMsgType(msg_type)),
    }
}

fn is_printable_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| (0x21..=0x7e).contains(b))
}

/// Auth grant bytes: empty (explicitly unauthenticated allow-listed endpoint)
/// or exactly `Bearer <token>` where `<token>` is a non-empty, bounded
/// sequence of visible ASCII bytes (0x21..=0x7e; no spaces, CR, LF, control
/// bytes or non-ASCII). An empty or whitespace placeholder token such as
/// `Bearer ` or `Bearer   ` is rejected: Checkpoint 2 condition 5.
pub fn validate_auth_grant(bytes: &[u8]) -> Result<(), ProtocolError> {
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() > MAX_TOKEN {
        return Err(ProtocolError::Malformed("auth grant too long"));
    }
    let token = bytes
        .strip_prefix(b"Bearer ")
        .ok_or(ProtocolError::Malformed("auth grant must start with 'Bearer '"))?;
    if token.is_empty() {
        return Err(ProtocolError::Malformed("empty bearer token"));
    }
    if !token.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(ProtocolError::Malformed("bearer token syntax"));
    }
    Ok(())
}

/// Encode a bounded `HTTP_REQUEST` body (method, auth grant, path, JSON body)
/// after validating every field and the auth grant. Rejects empty/whitespace
/// bearer placeholders before any header could be produced.
pub fn encode_http_request_body(
    method: u8,
    path: &str,
    auth_grant: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if !matches!(method, METHOD_GET | METHOD_POST | METHOD_PUT) {
        return Err(ProtocolError::Malformed("HTTP_REQUEST method"));
    }
    let path = path.as_bytes();
    if path.is_empty() || path.len() > MAX_PATH {
        return Err(ProtocolError::Malformed("HTTP_REQUEST path length"));
    }
    if path[0] != b'/' || !is_printable_ascii(path) {
        return Err(ProtocolError::Malformed("HTTP_REQUEST path syntax"));
    }
    validate_auth_grant(auth_grant)?;
    if body.len() > MAX_HTTP_REQUEST_BODY {
        return Err(ProtocolError::Malformed("HTTP_REQUEST body too large"));
    }
    let mut out = Vec::with_capacity(5 + auth_grant.len() + path.len() + body.len());
    out.push(method);
    out.extend_from_slice(&(auth_grant.len() as u16).to_be_bytes());
    out.extend_from_slice(&(path.len() as u16).to_be_bytes());
    out.extend_from_slice(path);
    out.extend_from_slice(auth_grant);
    out.extend_from_slice(body);
    Ok(out)
}

fn validate_sync_start(body: &[u8]) -> Result<(), ProtocolError> {
    let mut pos = 0usize;
    let need = |pos: usize, n: usize, body: &[u8]| -> Result<(), ProtocolError> {
        if body.len().saturating_sub(pos) < n {
            Err(ProtocolError::Malformed("SYNC_START truncated"))
        } else {
            Ok(())
        }
    };
    need(pos, 1, body)?;
    let room_count = body[pos] as usize;
    pos += 1;
    if room_count > MAX_ROOM_IDS {
        return Err(ProtocolError::Malformed("SYNC_START too many rooms"));
    }
    for _ in 0..room_count {
        need(pos, 2, body)?;
        let room_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if room_len == 0 || room_len > MAX_ROOM_ID {
            return Err(ProtocolError::Malformed("SYNC_START room_id length"));
        }
        need(pos, room_len + 1, body)?;
        if !is_printable_ascii(&body[pos..pos + room_len]) {
            return Err(ProtocolError::Malformed("SYNC_START room_id syntax"));
        }
        pos += room_len;
        let timeline_limit = body[pos];
        pos += 1;
        if timeline_limit > MAX_TIMELINE_LIMIT {
            return Err(ProtocolError::Malformed("SYNC_START room timeline_limit"));
        }
    }
    need(pos, 1, body)?;
    let range_count = body[pos] as usize;
    pos += 1;
    if range_count > MAX_LIST_RANGES {
        return Err(ProtocolError::Malformed("SYNC_START too many list ranges"));
    }
    for _ in 0..range_count {
        need(pos, 4, body)?;
        let start = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let end = u16::from_be_bytes([body[pos + 2], body[pos + 3]]);
        pos += 4;
        if end <= start || end - start > MAX_RANGE_SPAN {
            return Err(ProtocolError::Malformed("SYNC_START list range bounds"));
        }
    }
    need(pos, 4, body)?;
    let to_device_limit = body[pos];
    let timeline_limit = body[pos + 1];
    let timeout_ms = u16::from_be_bytes([body[pos + 2], body[pos + 3]]);
    pos += 4;
    if to_device_limit > MAX_TO_DEVICE_LIMIT {
        return Err(ProtocolError::Malformed("SYNC_START to_device_limit"));
    }
    if timeline_limit > MAX_TIMELINE_LIMIT {
        return Err(ProtocolError::Malformed("SYNC_START timeline_limit"));
    }
    if timeout_ms > MAX_SYNC_TIMEOUT_MS {
        return Err(ProtocolError::Malformed("SYNC_START timeout_ms"));
    }
    need(pos, 2, body)?;
    let auth_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if auth_len > MAX_TOKEN {
        return Err(ProtocolError::Malformed("SYNC_START auth too long"));
    }
    if body.len() != pos + auth_len {
        return Err(ProtocolError::Malformed("SYNC_START length mismatch"));
    }
    validate_auth_grant(&body[pos..])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn header(msg_type: u8, request_id: u32, flags: u8, seq: u16, total_len: u32) -> FrameHeader {
        FrameHeader {
            version: PROTOCOL_VERSION,
            msg_type,
            flags,
            request_id,
            seq,
            total_len,
            session_seq: 1,
        }
    }

    fn raw_frame(msg_type: u8, request_id: u32, flags: u8, seq: u16, total_len: u32, data: &[u8]) -> Vec<u8> {
        let payload_len = HEADER_LEN + data.len();
        let mut out = Vec::new();
        out.extend_from_slice(&(payload_len as u32).to_be_bytes());
        out.extend_from_slice(&header(msg_type, request_id, flags, seq, total_len).encode());
        out.extend_from_slice(data);
        out
    }

    /// One-shot encoder for tests: a fresh session sequence per call.
    fn enc(msg_type: u8, request_id: u32, body: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, ProtocolError> {
        encode_message(msg_type, request_id, &mut SendSeq::new(), body)
    }

    fn sample_http_request_body(body_len: usize) -> Vec<u8> {
        let path = b"/_matrix/client/v3/keys/query";
        let auth = b"Bearer headerless-probe";
        let mut body = Vec::new();
        body.push(METHOD_POST);
        body.extend_from_slice(&(auth.len() as u16).to_be_bytes());
        body.extend_from_slice(&(path.len() as u16).to_be_bytes());
        body.extend_from_slice(path);
        body.extend_from_slice(auth);
        body.resize(body.len() + body_len, b'{');
        body
    }

    fn sample_sync_start() -> Vec<u8> {
        let mut body = Vec::new();
        body.push(1u8); // one room
        let room = b"!cp1probe:test.invalid";
        body.extend_from_slice(&(room.len() as u16).to_be_bytes());
        body.extend_from_slice(room);
        body.push(4u8); // timeline limit
        body.push(1u8); // one range
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&8u16.to_be_bytes());
        body.push(16u8); // to-device limit
        body.push(8u8); // timeline limit
        body.extend_from_slice(&1000u16.to_be_bytes()); // timeout
        let auth = b"Bearer probe";
        body.extend_from_slice(&(auth.len() as u16).to_be_bytes());
        body.extend_from_slice(auth);
        body
    }

    fn sample_sync_ack() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&7u64.to_be_bytes());
        let pos = b"pos-cp1";
        body.extend_from_slice(&(pos.len() as u16).to_be_bytes());
        body.extend_from_slice(pos);
        body
    }

    fn sample_sync_batch(body_len: usize) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u64.to_be_bytes());
        body.extend_from_slice(&200u16.to_be_bytes());
        body.resize(body.len() + body_len, b'x');
        body
    }

    fn read_all(frames: &[Zeroizing<Vec<u8>>]) -> Vec<Message> {
        let mut bytes = Vec::new();
        for f in frames {
            bytes.extend_from_slice(f.as_slice());
        }
        let mut cursor = Cursor::new(bytes);
        let mut reasm = Reassembler::new();
        let mut out = Vec::new();
        loop {
            match read_message(&mut cursor, &mut reasm) {
                Ok(m) => out.push(m),
                Err(ProtocolError::Io(_)) => break,
                Err(e) => panic!("unexpected read error: {e}"),
            }
        }
        out
    }

    #[test]
    fn header_layout_and_roundtrip() {
        let frames = enc(MSG_PING, 42, &[]).unwrap();
        assert_eq!(frames.len(), 1);
        let f = &frames[0];
        assert_eq!(u32::from_be_bytes(f[..4].try_into().unwrap()) as usize, HEADER_LEN);
        assert_eq!(f[4], 3); // version
        assert_eq!(f[5], MSG_PING);
        assert_eq!(f[6], FLAG_FIN);
        assert_eq!(f[7], 0); // reserved
        assert_eq!(u32::from_be_bytes(f[8..12].try_into().unwrap()), 42);
        assert_eq!(u16::from_be_bytes(f[12..14].try_into().unwrap()), 0); // seq
        assert_eq!(u16::from_be_bytes(f[14..16].try_into().unwrap()), 0); // reserved2
        assert_eq!(u32::from_be_bytes(f[16..20].try_into().unwrap()), 0); // total_len
        assert_eq!(u32::from_be_bytes(f[20..24].try_into().unwrap()), 1); // session_seq
        let msgs = read_all(&frames);
        assert_eq!(msgs, vec![Message { msg_type: MSG_PING, request_id: 42, body: Zeroizing::new(Vec::new()) }]);
    }

    #[test]
    fn multi_chunk_roundtrip_and_frame_bound() {
        // 50 KiB HTTP_REQUEST body -> 4 frames (16368 * 3 + remainder).
        let body = sample_http_request_body(50_000);
        assert!(body.len() <= max_body_len(MSG_HTTP_REQUEST).unwrap());
        let frames = enc(MSG_HTTP_REQUEST, 7, &body).unwrap();
        assert_eq!(frames.len(), 4);
        for (i, f) in frames.iter().enumerate() {
            let outer = u32::from_be_bytes(f[..4].try_into().unwrap()) as usize;
            assert!(outer <= MAX_FRAME_PAYLOAD);
            assert_eq!(outer + 4, f.len());
            assert_eq!(f[5], MSG_HTTP_REQUEST);
            assert_eq!(u32::from_be_bytes(f[8..12].try_into().unwrap()), 7);
            assert_eq!(u16::from_be_bytes(f[12..14].try_into().unwrap()) as usize, i);
            assert_eq!(u32::from_be_bytes(f[16..20].try_into().unwrap()) as usize, body.len());
            let fin = f[6] & FLAG_FIN != 0;
            assert_eq!(fin, i == 3);
            let chunk_len = outer - HEADER_LEN;
            assert!(chunk_len <= MAX_CHUNK_DATA);
            if !fin {
                assert_eq!(chunk_len, MAX_CHUNK_DATA);
                assert_eq!(outer, MAX_FRAME_PAYLOAD);
            }
        }
        let msgs = read_all(&frames);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].request_id, 7);
        assert_eq!(msgs[0].msg_type, MSG_HTTP_REQUEST);
        assert_eq!(&msgs[0].body[..], &body[..]);

        // Exact boundary: one frame for exactly MAX_CHUNK_DATA, two for +1.
        let exact = enc(MSG_SYNC_BATCH, 1, &sample_sync_batch(MAX_CHUNK_DATA - 10)).unwrap();
        assert_eq!(exact.len(), 1);
        assert_eq!(u32::from_be_bytes(exact[0][..4].try_into().unwrap()) as usize, MAX_FRAME_PAYLOAD);
        let over = enc(MSG_SYNC_BATCH, 1, &sample_sync_batch(MAX_CHUNK_DATA - 9)).unwrap();
        assert_eq!(over.len(), 2);
        assert_eq!(read_all(&over)[0].body.len(), 10 + MAX_CHUNK_DATA - 9);

        // Max response-sized body (256 KiB) fits in 17 frames and round-trips.
        let batch = sample_sync_batch(MAX_SYNC_BATCH_BODY);
        let frames = enc(MSG_SYNC_BATCH, 9, &batch).unwrap();
        assert_eq!(frames.len(), (10 + MAX_SYNC_BATCH_BODY).div_ceil(MAX_CHUNK_DATA));
        for f in &frames {
            assert!(u32::from_be_bytes(f[..4].try_into().unwrap()) as usize <= MAX_FRAME_PAYLOAD);
        }
        let msgs = read_all(&frames);
        assert_eq!(msgs[0].body.len(), 10 + MAX_SYNC_BATCH_BODY);
    }

    #[test]
    fn all_message_types_roundtrip() {
        let mut cases: Vec<(u8, Vec<u8>)> = vec![
            (MSG_PING, Vec::new()),
            (MSG_PONG, Vec::new()),
            (MSG_SYNC_STOP, Vec::new()),
            (MSG_SYNC_STARTED, Vec::new()),
            (MSG_CANCEL, 55u32.to_be_bytes().to_vec()),
            (MSG_ERROR, E_PROTOCOL.to_be_bytes().to_vec()),
            (MSG_SYNC_ACK, sample_sync_ack()),
            (MSG_SYNC_START, sample_sync_start()),
            (MSG_SYNC_BATCH, sample_sync_batch(64)),
            (MSG_HTTP_RESPONSE, {
                let mut v = 200u16.to_be_bytes().to_vec();
                v.extend_from_slice(b"{\"ok\":true}");
                v
            }),
            (MSG_HTTP_REQUEST, sample_http_request_body(128)),
        ];
        for (msg_type, body) in cases.drain(..) {
            let frames = enc(msg_type, 99, &body).unwrap();
            let msgs = read_all(&frames);
            assert_eq!(msgs.len(), 1, "msg_type {msg_type:#x}");
            assert_eq!(msgs[0].msg_type, msg_type);
            assert_eq!(msgs[0].request_id, 99);
            assert_eq!(&msgs[0].body[..], &body[..]);
        }
    }

    #[test]
    fn rejects_header_violations_and_oversize_outer_frame() {
        let base = enc(MSG_PING, 1, &[]).unwrap().remove(0).to_vec();
        let parse = |bytes: Vec<u8>| -> Result<RawFrame, ProtocolError> {
            read_frame(&mut Cursor::new(bytes))
        };
        // version != 3
        let mut b = base.clone();
        b[4] = 1;
        assert!(matches!(parse(b), Err(ProtocolError::Version(1))));
        let mut b = base.clone();
        b[4] = 2;
        assert!(matches!(parse(b), Err(ProtocolError::Version(2))));
        // unknown msg_type
        let mut b = base.clone();
        b[5] = 0x99;
        assert!(matches!(parse(b), Err(ProtocolError::UnknownMsgType(0x99))));
        let mut b = base.clone();
        b[5] = 0x00;
        assert!(matches!(parse(b), Err(ProtocolError::UnknownMsgType(0))));
        // unknown flag bits
        let mut b = base.clone();
        b[6] |= 0x02;
        assert!(matches!(parse(b), Err(ProtocolError::BadFlags(_))));
        // non-zero reserved / reserved2
        let mut b = base.clone();
        b[7] = 1;
        assert_eq!(parse(b), Err(ProtocolError::ReservedNonZero));
        let mut b = base.clone();
        b[14] = 1;
        assert_eq!(parse(b), Err(ProtocolError::ReservedNonZero));
        let mut b = base.clone();
        b[15] = 1;
        assert_eq!(parse(b), Err(ProtocolError::ReservedNonZero));
        // total_len > cap(msg_type) rejected by header parse (no allocation)
        let mut b = base.clone();
        b[16..20].copy_from_slice(&(1u32).to_be_bytes()); // PING cap is 0
        assert!(matches!(parse(b), Err(ProtocolError::TotalLenTooLarge { msg_type: MSG_PING, .. })));
        let b = raw_frame(MSG_HTTP_RESPONSE, 1, FLAG_FIN, 0, (2 + MAX_HTTP_RESPONSE_BODY + 1) as u32, &[]);
        assert!(matches!(parse(b), Err(ProtocolError::TotalLenTooLarge { .. })));
        let b = raw_frame(MSG_SYNC_BATCH, 1, FLAG_FIN, 0, (10 + MAX_SYNC_BATCH_BODY + 1) as u32, &[]);
        assert!(matches!(parse(b), Err(ProtocolError::TotalLenTooLarge { .. })));
        let b = raw_frame(MSG_HTTP_REQUEST, 1, FLAG_FIN, 0, (5 + MAX_PATH + MAX_TOKEN + MAX_HTTP_REQUEST_BODY + 1) as u32, &[]);
        assert!(matches!(parse(b), Err(ProtocolError::TotalLenTooLarge { .. })));
        // outer frame length above MAX_FRAME_PAYLOAD refused before allocation
        let mut huge = Cursor::new([0x7f, 0xff, 0xff, 0xff]);
        assert!(matches!(read_frame(&mut huge), Err(ProtocolError::FrameTooLarge { .. })));
        let mut huge = Cursor::new([0x00, 0x00, 0x40, 0x01]); // 16385
        assert!(matches!(read_frame(&mut huge), Err(ProtocolError::FrameTooLarge { .. })));
        // frame shorter than header
        let mut tiny = Cursor::new([0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5]);
        assert!(matches!(read_frame(&mut tiny), Err(ProtocolError::Malformed(_))));
    }

    #[test]
    fn rejects_reassembly_violations_and_clears_state() {
        let frames = enc(MSG_HTTP_REQUEST, 11, &sample_http_request_body(40_000)).unwrap();
        assert!(frames.len() >= 3);
        let body_total = u32::from_be_bytes(frames[0][16..20].try_into().unwrap());

        let first = read_frame(&mut Cursor::new(frames[0].to_vec())).unwrap();
        let second = read_frame(&mut Cursor::new(frames[1].to_vec())).unwrap();
        let last = read_frame(&mut Cursor::new(frames[frames.len() - 1].to_vec())).unwrap();

        // seq mismatch on first frame
        let mut r = Reassembler::new();
        let mut bad = first.clone();
        bad.header.seq = 1;
        assert!(matches!(r.push_frame(bad), Err(ProtocolError::SeqMismatch { expected: 0, got: 1 })));
        assert!(!r.is_reassembling());

        // seq mismatch mid-reassembly (skip seq 1)
        let mut r = Reassembler::new();
        assert!(r.push_frame(first.clone()).unwrap().is_none());
        let mut skipped = last.clone();
        if skipped.header.seq != 2 {
            // build a frame with seq 2 (expects 1)
        }
        skipped.header.seq = 2;
        assert!(matches!(r.push_frame(skipped), Err(ProtocolError::SeqMismatch { expected: 1, got: 2 })));
        assert!(!r.is_reassembling());
        assert_eq!(r.buffered_len(), 0);

        // seq u16::MAX rejected (overflow cannot be reached under caps)
        let mut r = Reassembler::new();
        let mut maxseq = first.clone();
        maxseq.header.seq = u16::MAX;
        assert!(matches!(r.push_frame(maxseq), Err(ProtocolError::SeqMismatch { .. })));

        // mismatched request_id mid-reassembly
        let mut r = Reassembler::new();
        assert!(r.push_frame(first.clone()).unwrap().is_none());
        let mut other_id = second.clone();
        other_id.header.request_id = 12;
        assert_eq!(r.push_frame(other_id), Err(ProtocolError::MessageMismatch));
        assert!(!r.is_reassembling());

        // mismatched msg_type mid-reassembly
        let mut r = Reassembler::new();
        assert!(r.push_frame(first.clone()).unwrap().is_none());
        let mut other_type = second.clone();
        other_type.header.msg_type = MSG_SYNC_BATCH;
        assert_eq!(r.push_frame(other_type), Err(ProtocolError::MessageMismatch));
        assert!(!r.is_reassembling());

        // mismatched total_len mid-reassembly
        let mut r = Reassembler::new();
        assert!(r.push_frame(first.clone()).unwrap().is_none());
        let mut other_total = second.clone();
        other_total.header.total_len = body_total - 1;
        assert_eq!(r.push_frame(other_total), Err(ProtocolError::LengthMismatch));

        // FIN early (first chunk marked FIN while total_len is larger)
        let mut r = Reassembler::new();
        let mut early = first.clone();
        early.header.flags |= FLAG_FIN;
        assert_eq!(r.push_frame(early), Err(ProtocolError::LengthMismatch));
        assert!(!r.is_reassembling());

        // FIN with extra bytes (single-frame message body extended by 1 byte)
        let mut r = Reassembler::new();
        let ping_like = raw_frame(MSG_ERROR, 1, FLAG_FIN, 0, 2, &[0, 1, 2]);
        let f = read_frame(&mut Cursor::new(ping_like)).unwrap();
        assert_eq!(r.push_frame(f), Err(ProtocolError::LengthMismatch));

        // FIN one byte short
        let mut r = Reassembler::new();
        let short = raw_frame(MSG_ERROR, 1, FLAG_FIN, 0, 2, &[0]);
        let f = read_frame(&mut Cursor::new(short)).unwrap();
        assert_eq!(r.push_frame(f), Err(ProtocolError::LengthMismatch));

        // non-FIN short chunk
        let mut r = Reassembler::new();
        let short_chunk = raw_frame(MSG_SYNC_BATCH, 1, 0, 0, 100, &[0u8; 10]);
        let f = read_frame(&mut Cursor::new(short_chunk)).unwrap();
        assert_eq!(r.push_frame(f), Err(ProtocolError::LengthMismatch));

        // zero-length misuse
        let mut r = Reassembler::new();
        let nonfin_empty = raw_frame(MSG_PING, 1, 0, 0, 0, &[]);
        let f = read_frame(&mut Cursor::new(nonfin_empty)).unwrap();
        assert_eq!(r.push_frame(f), Err(ProtocolError::ZeroLengthMisuse));

        let mut r = Reassembler::new();
        let empty_with_data = raw_frame(MSG_PING, 1, FLAG_FIN, 0, 0, &[1]);
        let f = read_frame(&mut Cursor::new(empty_with_data)).unwrap();
        assert!(matches!(
            r.push_frame(f),
            Err(ProtocolError::ZeroLengthMisuse) | Err(ProtocolError::LengthMismatch)
        ));

        let mut r = Reassembler::new();
        let nonfin_empty_long = raw_frame(MSG_SYNC_BATCH, 1, 0, 0, 5000, &[]);
        let f = read_frame(&mut Cursor::new(nonfin_empty_long)).unwrap();
        assert_eq!(r.push_frame(f), Err(ProtocolError::ZeroLengthMisuse));

        // zero-length FIN for a type that requires fields is rejected by payload validation
        let mut r = Reassembler::new();
        let empty_error = raw_frame(MSG_ERROR, 1, FLAG_FIN, 0, 0, &[]);
        let f = read_frame(&mut Cursor::new(empty_error)).unwrap();
        assert!(matches!(r.push_frame(f), Err(ProtocolError::Malformed(_))));

        // state is cleared after an error: a fresh valid message still reassembles
        let mut r = Reassembler::new();
        assert!(matches!(r.push_frame(first.clone()), Ok(None)));
        let mut bad = first.clone();
        bad.header.request_id = 77;
        assert!(r.push_frame(bad).is_err());
        assert!(!r.is_reassembling());
        for f in frames.iter().skip(1) {
            let rf = read_frame(&mut Cursor::new(f.to_vec())).unwrap();
            let _ = r.push_frame(rf);
        }
        // The remaining frames no longer form a valid start (seq 1), so error, then a clean message works.
        assert!(!r.is_reassembling());
        let ping = enc(MSG_PING, 5, &[]).unwrap().remove(0).to_vec();
        let mut rf = read_frame(&mut Cursor::new(ping)).unwrap();
        // The receiver already accepted session_seq 1, so stamp the fresh
        // message with the next session sequence it would see.
        rf.header.session_seq = 2;
        assert!(matches!(r.push_frame(rf), Ok(Some(Message { msg_type: MSG_PING, request_id: 5, .. }))));
    }

    #[test]
    fn rejects_invalid_message_payloads() {
        // Encoder refuses invalid shapes before framing.
        let mut bad_http = sample_http_request_body(10);
        bad_http[0] = 9;
        assert!(enc(MSG_HTTP_REQUEST, 1, &bad_http).is_err());
        let mut bad_http = sample_http_request_body(10);
        let path_len = u16::from_be_bytes([bad_http[3], bad_http[4]]) as usize;
        bad_http[5] = b'x'; // path no longer starts with '/'
        let _ = path_len;
        assert!(enc(MSG_HTTP_REQUEST, 1, &bad_http).is_err());
        // HTTP_REQUEST body over 64 KiB
        assert!(enc(MSG_HTTP_REQUEST, 1, &sample_http_request_body(MAX_HTTP_REQUEST_BODY + 1)).is_err());
        // HTTP_RESPONSE / SYNC_BATCH over 256 KiB
        let mut resp = 200u16.to_be_bytes().to_vec();
        resp.resize(2 + MAX_HTTP_RESPONSE_BODY + 1, b'x');
        assert!(enc(MSG_HTTP_RESPONSE, 1, &resp).is_err());
        let batch = sample_sync_batch(MAX_SYNC_BATCH_BODY + 1);
        assert!(enc(MSG_SYNC_BATCH, 1, &batch).is_err());
        // ERROR/CANCEL exact lengths, PING non-empty
        assert!(enc(MSG_ERROR, 1, &[0]).is_err());
        assert!(enc(MSG_CANCEL, 1, &[0, 0, 0]).is_err());
        assert!(enc(MSG_PING, 1, &[0]).is_err());
        // SYNC_ACK next_pos > 1024
        let mut ack = 1u64.to_be_bytes().to_vec();
        ack.extend_from_slice(&((MAX_NEXT_POS + 1) as u16).to_be_bytes());
        ack.resize(10 + MAX_NEXT_POS + 1, b'p');
        assert!(enc(MSG_SYNC_ACK, 1, &ack).is_err());
        // SYNC_ACK with next_pos containing a control byte
        let mut ack = 1u64.to_be_bytes().to_vec();
        ack.extend_from_slice(&2u16.to_be_bytes());
        ack.extend_from_slice(b"a\n");
        assert!(enc(MSG_SYNC_ACK, 1, &ack).is_err());
        // SYNC_START violations: too many rooms, range span > 8, timeout > 5000, truncated
        let good = sample_sync_start();
        assert!(enc(MSG_SYNC_START, 1, &good).is_ok());
        let mut bad = good.clone();
        bad[0] = (MAX_ROOM_IDS + 1) as u8;
        assert!(enc(MSG_SYNC_START, 1, &bad).is_err());
        let mut bad = good.clone();
        // layout: room_count(1) + room_len(2) + room(23) + timeline(1) + range_count(1)
        let range_off = 1 + 2 + b"!cp1probe:test.invalid".len() + 1 + 1;
        bad[range_off + 2..range_off + 4].copy_from_slice(&100u16.to_be_bytes());
        assert!(enc(MSG_SYNC_START, 1, &bad).is_err());
        let mut bad = good.clone();
        let timeout_off = range_off + 4 + 2;
        bad[timeout_off..timeout_off + 2].copy_from_slice(&(MAX_SYNC_TIMEOUT_MS + 1).to_be_bytes());
        assert!(enc(MSG_SYNC_START, 1, &bad).is_err());
        assert!(enc(MSG_SYNC_START, 1, &good[..good.len() - 1]).is_err());
        // A valid frame wrapping an invalid body is rejected at reassembly completion.
        let frame = raw_frame(MSG_ERROR, 3, FLAG_FIN, 0, 1, &[0]);
        let mut r = Reassembler::new();
        let f = read_frame(&mut Cursor::new(frame)).unwrap();
        assert!(matches!(r.push_frame(f), Err(ProtocolError::Malformed(_))));
    }

    #[test]
    fn no_partial_allocation_on_oversize_total_len() {
        // Header-only frame announcing a total_len far above the cap for the
        // type: rejected by header parse and by the reassembler without
        // allocating or buffering anything.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(HEADER_LEN as u32).to_be_bytes());
        bytes.extend_from_slice(
            &header(MSG_HTTP_RESPONSE, 1, FLAG_FIN, 0, 0x00ff_ffff).encode(),
        );
        let mut r = Reassembler::new();
        match read_frame(&mut Cursor::new(bytes)) {
            Err(ProtocolError::TotalLenTooLarge { msg_type: MSG_HTTP_RESPONSE, .. }) => {}
            other => panic!("expected TotalLenTooLarge, got {other:?}"),
        }
        assert!(!r.is_reassembling());
        assert_eq!(r.buffered_len(), 0);
        // Even if a frame is constructed directly with the oversize total_len,
        // push_frame refuses it before allocating.
        let bad = RawFrame {
            header: header(MSG_SYNC_BATCH, 1, 0, 0, 0x00ff_ffff),
            data: Zeroizing::new(Vec::new()),
        };
        assert!(matches!(r.push_frame(bad), Err(ProtocolError::TotalLenTooLarge { .. })));
        assert!(!r.is_reassembling());
        assert_eq!(r.buffered_len(), 0);
    }

    #[test]
    fn auth_grant_rejects_empty_or_whitespace_bearer_placeholders() {
        // Valid grants.
        validate_auth_grant(b"").unwrap();
        validate_auth_grant(b"Bearer probe-token").unwrap();
        let longest = format!("Bearer {}", "a".repeat(MAX_TOKEN - "Bearer ".len()));
        assert_eq!(longest.len(), MAX_TOKEN);
        validate_auth_grant(longest.as_bytes()).unwrap();
        // Invalid: empty token after scheme, whitespace, CR/LF, control,
        // non-ASCII, wrong scheme, too long.
        for bad in [
            "Bearer ",
            "Bearer  ",
            "Bearer\t",
            "Bearer tok en",
            "Bearer tok\r",
            "Bearer tok\n",
            "Bearer tok\r\nX-Injected: 1",
            "Bearer tok\0",
            "Bearer tok\x7f",
            "Bearer tök",
            "bearer tok",
            "Basic dG9r",
            "probe",
        ] {
            assert!(validate_auth_grant(bad.as_bytes()).is_err(), "must reject auth grant {bad:?}");
        }
        let too_long = format!("Bearer {}", "a".repeat(MAX_TOKEN));
        assert!(validate_auth_grant(too_long.as_bytes()).is_err());
        // encode_http_request_body rejects before building an IPC body.
        let err = encode_http_request_body(METHOD_POST, "/_matrix/client/v3/keys/upload", b"Bearer ", b"{}")
            .unwrap_err();
        assert!(matches!(err, ProtocolError::Malformed("empty bearer token")));
        let err = encode_http_request_body(METHOD_POST, "/_matrix/client/v3/keys/upload", b"Bearer   ", b"{}")
            .unwrap_err();
        assert!(matches!(err, ProtocolError::Malformed("bearer token syntax")));
        assert!(encode_http_request_body(
            METHOD_POST,
            "/_matrix/client/v3/keys/upload",
            b"Bearer x\r\nY: z",
            b"{}"
        )
        .is_err());
        // Valid encode round-trips through validation, including unauth empty.
        let ok = encode_http_request_body(
            METHOD_POST,
            "/_matrix/client/v3/keys/upload",
            b"Bearer probe-token",
            b"{}",
        )
        .unwrap();
        validate_message(MSG_HTTP_REQUEST, &ok).unwrap();
        // A hand-built HTTP_REQUEST body carrying `Bearer ` is rejected.
        let mut bad = ok.clone();
        let path_len = u16::from_be_bytes([bad[3], bad[4]]) as usize;
        let auth_off = 5 + path_len;
        bad[auth_off + 6] = b' '; // overwrite 'p' -> "Bearer  probe-token"? rebuild cleanly:
        let mut raw = Vec::new();
        raw.push(METHOD_POST);
        raw.extend_from_slice(&(7u16).to_be_bytes());
        let p = b"/_matrix/client/v3/keys/upload";
        raw.extend_from_slice(&(p.len() as u16).to_be_bytes());
        raw.extend_from_slice(p);
        raw.extend_from_slice(b"Bearer ");
        raw.extend_from_slice(b"{}");
        assert!(validate_message(MSG_HTTP_REQUEST, &raw).is_err());
        // SYNC_START with `Bearer ` is rejected as well.
        let mut ss = sample_sync_start();
        let auth_len_off = ss.len() - b"Bearer probe".len() - 2;
        let al = b"Bearer ".len();
        ss[auth_len_off..auth_len_off + 2].copy_from_slice(&(al as u16).to_be_bytes());
        ss.truncate(auth_len_off + 2);
        ss.extend_from_slice(b"Bearer ");
        assert!(validate_message(MSG_SYNC_START, &ss).is_err());
    }

    #[test]
    fn partial_reset_wipes_buffer_net() {
        // A multi-chunk HTTP_RESPONSE: after the first chunk the reassembler
        // holds a partial plaintext buffer. Mirrors the core ipc_http test so
        // both wipe accessors are exercised wherever protocol.rs is compiled.
        let mut payload = 200u16.to_be_bytes().to_vec();
        payload.resize(2 + MAX_CHUNK_DATA + 100, 0xAB);
        let frames = enc(MSG_HTTP_RESPONSE, 3, &payload).unwrap();
        assert!(frames.len() >= 2);
        let frame = read_frame(&mut frames[0].as_slice()).unwrap();
        assert!(frame.data.iter().any(|&b| b != 0));
        let mut r = Reassembler::new();
        assert!(r.push_frame(frame).unwrap().is_none());
        let before = r.partial_buf_for_test().expect("partial buffered").to_vec();
        assert!(!before.is_empty());
        assert!(before.iter().any(|&b| b != 0));

        r.reset();

        assert!(!r.is_reassembling());
        assert_eq!(r.buffered_len(), 0);
        let after = r.last_reset_buf_for_test().expect("reset kept wiped buffer for test");
        assert_eq!(after.len(), before.len());
        assert!(after.iter().all(|&b| b == 0));
        assert!(r.partial_buf_for_test().is_none());
    }

    #[test]
    fn replayed_frame_is_rejected() {
        // One frame, stamped with session_seq 1; feeding the same wire frame
        // twice: the first is accepted, the replay is rejected.
        let mut session = SendSeq::new();
        let wire = encode_message(MSG_PING, 7, &mut session, &[]).unwrap().remove(0).to_vec();
        let mut r = Reassembler::new();
        let first = read_frame(&mut Cursor::new(wire.clone())).unwrap();
        assert!(matches!(
            r.push_frame(first),
            Ok(Some(Message { msg_type: MSG_PING, request_id: 7, .. }))
        ));
        let replay = read_frame(&mut Cursor::new(wire)).unwrap();
        assert_eq!(replay.header.session_seq, 1);
        assert_eq!(r.push_frame(replay), Err(ProtocolError::Replay { last: 1, got: 1 }));
        // The rejected replay did not advance the receiver's counter: the next
        // legitimate frame (session_seq 2) is still accepted.
        let next = encode_message(MSG_PING, 8, &mut session, &[]).unwrap().remove(0).to_vec();
        let rf = read_frame(&mut Cursor::new(next)).unwrap();
        assert_eq!(rf.header.session_seq, 2);
        assert!(matches!(
            r.push_frame(rf),
            Ok(Some(Message { msg_type: MSG_PING, request_id: 8, .. }))
        ));
    }

    #[test]
    fn decreasing_seq_is_rejected() {
        // Five frames from one session: session_seq 1..=5.
        let mut session = SendSeq::new();
        let mut frames = Vec::new();
        for id in 1..=5u32 {
            frames.push(encode_message(MSG_PING, id, &mut session, &[]).unwrap().remove(0).to_vec());
        }
        let mut r = Reassembler::new();
        let f5 = read_frame(&mut Cursor::new(frames[4].clone())).unwrap();
        assert_eq!(f5.header.session_seq, 5);
        assert!(matches!(
            r.push_frame(f5),
            Ok(Some(Message { msg_type: MSG_PING, request_id: 5, .. }))
        ));
        // seq 3 is below the last accepted seq (5): rejected as a replay.
        let f3 = read_frame(&mut Cursor::new(frames[2].clone())).unwrap();
        assert_eq!(f3.header.session_seq, 3);
        assert_eq!(r.push_frame(f3), Err(ProtocolError::Replay { last: 5, got: 3 }));
    }

    #[test]
    fn send_seq_overflow_fails_closed() {
        let mut s = SendSeq::from_raw_for_test(u32::MAX - 1);
        assert!(s.stamp().is_ok()); // reaches u32::MAX
        assert_eq!(s.raw(), u32::MAX);
        let err = s.stamp().unwrap_err(); // must fail closed
        assert_eq!(err, ProtocolError::SeqOverflow);
        // Must NOT wrap to 0 or 1.
        assert_eq!(s.raw(), u32::MAX);
    }

    #[test]
    fn encoded_frames_are_zeroizing_and_write_errors_fail_closed() {
        let body = sample_http_request_body(32);
        let needle = b"Bearer headerless-probe";
        let mut frames = enc(MSG_HTTP_REQUEST, 21, &body).unwrap();
        assert!(frames
            .iter()
            .any(|f| f.as_slice().windows(needle.len()).any(|w| w == needle)));
        for f in &mut frames {
            f.zeroize();
        }
        assert!(frames.iter().all(|f| f.iter().all(|&b| b == 0)));

        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("write refused"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("flush refused"))
            }
        }
        let err = write_message(
            &mut FailingWriter,
            &mut SendSeq::new(),
            MSG_HTTP_REQUEST,
            21,
            &body,
        )
        .unwrap_err();
        assert!(matches!(err, ProtocolError::Io(_)));
    }
}

//! Bounded length-prefixed framing for request/response IPC payloads.
//!
//! Every frame carries an explicit 4-byte big-endian length prefix and is
//! rejected before allocation if it exceeds the per-direction cap. The crate
//! is dependency-free (standard library only), forbids `unsafe`, and keeps
//! the bounds and validation behavior deterministic for callers.
//!
//! # Example
//!
//! ```
//! use indigo_framing::{read_frame, write_frame, MAX_REQUEST_FRAME};
//!
//! let mut wire = Vec::new();
//! write_frame(&mut wire, b"hello", MAX_REQUEST_FRAME)?;
//! let payload = read_frame(&mut std::io::Cursor::new(wire), MAX_REQUEST_FRAME)?;
//! assert_eq!(payload, b"hello");
//! # Ok::<(), indigo_framing::FrameError>(())
//! ```
//!
//! Request payload (inside the outer frame, max 1024 bytes):
//!   version u8 (1), kind u8 (1 = HttpGet), path_len u16 BE, host_len u16 BE,
//!   path UTF-8, host UTF-8
//! Response payload (inside the outer frame, max 8 + 64 KiB):
//!   version u8 (1), reserved u8 (0), http_status u16 BE, body_len u32 BE,
//!   body bytes
#![forbid(unsafe_code)]
use std::fmt;
use std::io::{self, Read, Write};

/// Framing protocol version byte (currently `1`).
pub const PROTOCOL_VERSION: u8 = 1;
/// Message kind byte for a bounded HTTP GET request payload.
pub const KIND_HTTP_GET: u8 = 1;
/// Maximum length in bytes of a request path.
pub const MAX_PATH: usize = 256;
/// Maximum length in bytes of a request host.
pub const MAX_HOST: usize = 256;
/// Maximum payload size in bytes for one encoded request frame (excluding the
/// 4-byte outer length prefix).
pub const MAX_REQUEST_FRAME: usize = 1024;
/// Maximum response body size in bytes.
pub const MAX_RESPONSE_BODY: usize = 64 * 1024;
/// Maximum payload size in bytes for one response frame (8-byte response header
/// plus [`MAX_RESPONSE_BODY`]).
pub const MAX_RESPONSE_FRAME: usize = 8 + MAX_RESPONSE_BODY;

/// Error returned when a frame cannot be encoded, decoded, read, or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// An underlying I/O operation failed.
    Io(String),
    /// A frame or body length exceeds the configured maximum.
    TooLarge {
        /// The length that was requested or announced.
        len: usize,
        /// The maximum permitted length.
        max: usize,
    },
    /// The frame is structurally invalid or violates field rules.
    Malformed(&'static str),
}
impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "io error: {e}"),
            FrameError::TooLarge { len, max } => write!(f, "frame length {len} exceeds cap {max}"),
            FrameError::Malformed(why) => write!(f, "malformed frame: {why}"),
        }
    }
}
impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        FrameError::Io(e.to_string())
    }
}

/// Shared request-host grammar for encode and decode.
///
/// A valid host is a non-empty ASCII string of at most [`MAX_HOST`] bytes
/// containing only alphanumeric characters and `.`, `-`, `:`, `[`, or `]`
/// (covering DNS names, optional `host:port`, and bracketed IPv6 literals).
/// Any other byte (including controls, spaces, `!`, `@`, and `/`) fails closed.
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

/// Encode a framed request (outer 4-byte length + request payload).
pub fn encode_request(path: &str, host: &str) -> Result<Vec<u8>, FrameError> {
    if path.is_empty() || path.len() > MAX_PATH || !path.starts_with('/') || path.bytes().any(|b| b == 0 || b == b' ' || b == b'\r' || b == b'\n') {
        return Err(FrameError::Malformed("invalid request path"));
    }
    if !valid_host(host) {
        return Err(FrameError::Malformed("invalid request host"));
    }
    let need = 6 + path.len() + host.len();
    if need > MAX_REQUEST_FRAME {
        return Err(FrameError::TooLarge { len: need, max: MAX_REQUEST_FRAME });
    }
    let mut out = Vec::with_capacity(4 + need);
    out.extend_from_slice(&(need as u32).to_be_bytes());
    out.push(PROTOCOL_VERSION);
    out.push(KIND_HTTP_GET);
    out.extend_from_slice(&(path.len() as u16).to_be_bytes());
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(host.as_bytes());
    Ok(out)
}

/// Encode a response payload (for the net worker side / host tests).
pub fn encode_response(status: u16, body: &[u8]) -> Result<Vec<u8>, FrameError> {
    if body.len() > MAX_RESPONSE_BODY {
        return Err(FrameError::TooLarge { len: body.len(), max: MAX_RESPONSE_BODY });
    }
    let need = 8 + body.len();
    let mut out = Vec::with_capacity(need);
    out.push(PROTOCOL_VERSION);
    out.push(0);
    out.extend_from_slice(&status.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Decode a response payload into `(status, body)` with strict caps.
pub fn decode_response(payload: &[u8]) -> Result<(u16, Vec<u8>), FrameError> {
    if payload.len() < 8 {
        return Err(FrameError::Malformed("response shorter than header"));
    }
    if payload[0] != PROTOCOL_VERSION || payload[1] != 0 {
        return Err(FrameError::Malformed("response version/reserved"));
    }
    let status = u16::from_be_bytes([payload[2], payload[3]]);
    let body_len = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    if body_len > MAX_RESPONSE_BODY {
        return Err(FrameError::TooLarge { len: body_len, max: MAX_RESPONSE_BODY });
    }
    if payload.len() != 8 + body_len {
        return Err(FrameError::Malformed("response body length mismatch"));
    }
    let mut body = Vec::new();
    body.try_reserve_exact(body_len).map_err(|_| FrameError::Malformed("body allocation refused"))?;
    body.extend_from_slice(&payload[8..]);
    Ok((status, body))
}

/// Decode a request payload into `(path, host)` with strict caps.
pub fn decode_request(payload: &[u8]) -> Result<(String, String), FrameError> {
    if payload.len() < 6 {
        return Err(FrameError::Malformed("request shorter than header"));
    }
    if payload[0] != PROTOCOL_VERSION || payload[1] != KIND_HTTP_GET {
        return Err(FrameError::Malformed("request version/kind"));
    }
    let path_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    let host_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if path_len == 0 || path_len > MAX_PATH || host_len == 0 || host_len > MAX_HOST {
        return Err(FrameError::Malformed("request field length"));
    }
    if payload.len() != 6 + path_len + host_len {
        return Err(FrameError::Malformed("request length mismatch"));
    }
    let path = std::str::from_utf8(&payload[6..6 + path_len]).map_err(|_| FrameError::Malformed("path not UTF-8"))?;
    let host = std::str::from_utf8(&payload[6 + path_len..]).map_err(|_| FrameError::Malformed("host not UTF-8"))?;
    if !path.starts_with('/') || !path.bytes().all(|b| !b.is_ascii_control() && b != b' ') {
        return Err(FrameError::Malformed("request path syntax"));
    }
    if !valid_host(host) {
        return Err(FrameError::Malformed("request host syntax"));
    }
    Ok((path.to_string(), host.to_string()))
}

/// Write one length-prefixed frame, refusing any length above `max`.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8], max: usize) -> Result<(), FrameError> {
    if payload.len() > max {
        return Err(FrameError::TooLarge { len: payload.len(), max });
    }
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

/// Read one length-prefixed frame, refusing an announced length above `max`
/// before allocating its buffer.
pub fn read_frame<R: Read>(r: &mut R, max: usize) -> Result<Vec<u8>, FrameError> {
    let mut h = [0u8; 4];
    r.read_exact(&mut h)?;
    let len = u32::from_be_bytes(h) as usize;
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| FrameError::Malformed("frame allocation refused"))?;
    buf.resize(len, 0);
    r.read_exact(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip_and_bounds() {
        let frame = encode_request("/_matrix/client/versions", "matrix.org").unwrap();
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        assert!(len <= MAX_REQUEST_FRAME);
        assert_eq!(frame[4], PROTOCOL_VERSION);
        assert_eq!(frame[5], KIND_HTTP_GET);
        let mut cur = std::io::Cursor::new(frame.clone());
        let payload = read_frame(&mut cur, MAX_REQUEST_FRAME).unwrap();
        assert_eq!(&payload[..], &frame[4..]);
        // Oversize announced length is refused before allocation.
        let mut huge = std::io::Cursor::new([0x7fu8, 0xff, 0xff, 0xff]);
        assert!(matches!(read_frame(&mut huge, MAX_REQUEST_FRAME), Err(FrameError::TooLarge { .. })));
        // Malformed path/host and oversize path.
        assert!(encode_request("relative", "matrix.org").is_err());
        assert!(encode_request("/ok", "bad host").is_err());
        assert!(encode_request(&format!("/{}", "a".repeat(MAX_PATH + 1)), "matrix.org").is_err());
    }

    #[test]
    fn decode_request_roundtrip_and_bounds() {
        let frame = encode_request("/_matrix/client/versions", "matrix.org").unwrap();
        let (path, host) = decode_request(&frame[4..]).unwrap();
        assert_eq!((path.as_str(), host.as_str()), ("/_matrix/client/versions", "matrix.org"));
        assert!(decode_request(&frame[4..frame.len() - 1]).is_err());
        let mut bad = frame[4..].to_vec();
        bad[1] = 9;
        assert!(decode_request(&bad).is_err());
    }

    #[test]
    fn response_roundtrip_and_bounds() {
        let body = b"{\"versions\":[\"v1.1\"]}";
        let payload = encode_response(200, body).unwrap();
        let (status, got) = decode_response(&payload).unwrap();
        assert_eq!((status, got.as_slice()), (200, &body[..]));
        // Oversize response body.
        assert!(matches!(encode_response(200, &vec![0u8; MAX_RESPONSE_BODY + 1]), Err(FrameError::TooLarge { .. })));
        // Length mismatch/malformed header rejected.
        let mut bad = payload.clone();
        bad[3] = 0;
        bad[4] = 0;
        bad[5] = 0;
        bad[6] = 0x10;
        assert!(matches!(decode_response(&bad), Err(FrameError::Malformed(_)) | Err(FrameError::TooLarge { .. })));
        let mut zero = payload.clone();
        zero[0] = 2;
        assert!(matches!(decode_response(&zero), Err(FrameError::Malformed(_))));
        // Oversize outer frame announced on read is refused.
        let mut huge = std::io::Cursor::new([0x00, 0x02, 0x00, 0x00]);
        assert!(matches!(read_frame(&mut huge, MAX_RESPONSE_FRAME), Err(FrameError::TooLarge { .. })));
    }

    #[test]
    fn write_frame_rejects_oversize_without_writing() {
        let mut out = Vec::new();
        let err = write_frame(&mut out, &[1u8; 9], 8).unwrap_err();
        assert_eq!(
            err,
            FrameError::TooLarge {
                len: 9,
                max: 8
            }
        );
        assert!(out.is_empty());
    }

    #[test]
    fn read_frame_handles_empty_frames_and_truncated_headers() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &[], 16).unwrap();
        let payload = read_frame(&mut std::io::Cursor::new(wire), 16).unwrap();
        assert!(payload.is_empty());

        let mut short = std::io::Cursor::new([0x00u8, 0x01]);
        assert!(matches!(read_frame(&mut short, 16), Err(FrameError::Io(_))));
    }

    #[test]
    fn decode_rejects_bad_lengths_and_hosts() {
        let mut payload = encode_request("/ok", "host").unwrap()[4..].to_vec();
        let mut bad_len = payload.clone();
        bad_len[2..4].copy_from_slice(&((MAX_PATH as u16) + 1).to_be_bytes());
        assert!(matches!(decode_request(&bad_len), Err(FrameError::Malformed(_))));
        // Mutate the host bytes to a forbidden character without changing lengths.
        payload[6 + 3] = b'@';
        assert!(matches!(decode_request(&payload), Err(FrameError::Malformed(_))));
    }

    fn request_payload_with_host(path: &str, host: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + path.len() + host.len());
        out.push(PROTOCOL_VERSION);
        out.push(KIND_HTTP_GET);
        out.extend_from_slice(&(path.len() as u16).to_be_bytes());
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(host.as_bytes());
        out
    }

    #[test]
    fn request_host_grammar_is_shared_by_encode_and_decode() {
        let valid = vec![
            "matrix.org".to_string(),
            "aA0".to_string(),
            "host-name.example".to_string(),
            "host:8448".to_string(),
            "[2001:db8::1]".to_string(),
            "[::1]:8448".to_string(),
            "a".repeat(MAX_HOST),
            ".".to_string(),
            "-".to_string(),
            ":".to_string(),
            "[".to_string(),
            "]".to_string(),
        ];
        let invalid = vec![
            String::new(),
            "bad!".to_string(),
            "user@host".to_string(),
            "bad/host".to_string(),
            "bad host".to_string(),
            "bad\nhost".to_string(),
            "bad\thost".to_string(),
            "bad\u{0}host".to_string(),
            "bad\u{7f}host".to_string(),
            "bad%20host".to_string(),
            "hé".to_string(),
            "a".repeat(MAX_HOST + 1),
        ];
        for host in valid.iter().chain(invalid.iter()) {
            let payload = request_payload_with_host("/ok", host);
            let encode_ok = encode_request("/ok", host).is_ok();
            let decode_ok = decode_request(&payload).is_ok();
            assert_eq!(encode_ok, decode_ok, "encode/decode disagree for {host:?}");
            if valid.contains(host) {
                assert!(encode_ok && decode_ok, "valid host rejected: {host:?}");
            } else {
                assert!(!encode_ok && !decode_ok, "invalid host accepted: {host:?}");
            }
        }
    }
}

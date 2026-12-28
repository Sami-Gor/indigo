//! Bounded HTTP-over-IPC helper for indigo-core (Checkpoint 3).
//!
//! Core has no network capability: every HTTP exchange goes through the
//! capability-scoped IPC channel to indigo-net as a protocol v3
//! `HTTP_REQUEST` / `HTTP_RESPONSE` pair. This helper writes one
//! `AuthorizedRequest` (validated token or explicit unauthenticated) and
//! reads the matching reply. Response bodies are zeroized on Drop.
#![forbid(unsafe_code)]
use std::fmt;
use std::io::{Read, Write};

use zeroize::{Zeroize, Zeroizing};

use crate::auth::AuthorizedRequest;
use crate::protocol::{
    self, Reassembler, SendSeq, MSG_ERROR, MSG_HTTP_REQUEST, MSG_HTTP_RESPONSE, MSG_PING, MSG_PONG,
};

/// Static, non-secret IPC HTTP errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcHttpError {
    Encode,
    Auth,
    Write,
    Read,
    BadResponse,
    RequestIdMismatch,
    RemoteError(u16),
    PingLimit,
}

impl fmt::Display for IpcHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcHttpError::Encode => write!(f, "ipc http: encode failed"),
            IpcHttpError::Auth => write!(f, "ipc http: authorization rejected"),
            IpcHttpError::Write => write!(f, "ipc http: write failed"),
            IpcHttpError::Read => write!(f, "ipc http: read failed"),
            IpcHttpError::BadResponse => write!(f, "ipc http: unexpected message"),
            IpcHttpError::RequestIdMismatch => write!(f, "ipc http: request id mismatch"),
            IpcHttpError::RemoteError(c) => write!(f, "ipc http: remote error code {c}"),
            IpcHttpError::PingLimit => write!(f, "ipc http: ping limit exceeded"),
        }
    }
}

impl std::error::Error for IpcHttpError {}

/// A bounded HTTP reply carried over IPC (`status u16 BE || body`). The body
/// buffer is zeroized on Drop; `Debug` prints only lengths.
pub struct HttpReply {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
}

impl HttpReply {
    pub fn body_len(&self) -> usize {
        self.body.len()
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Explicit wipe of the body (in addition to the Drop wipe).
    pub fn wipe_and_check(&mut self) -> bool {
        self.body.zeroize();
        self.body.iter().all(|&b| b == 0)
    }
}

impl Drop for HttpReply {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

impl fmt::Debug for HttpReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpReply")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Maximum `MSG_PONG` replies sent before failing a PING flood closed.
const MAX_PING_REPLIES: usize = 8;
/// Hard cap on total IPC messages read while waiting for one reply.
const MAX_READ_ITERATIONS: usize = 16;

/// Send one bounded `HTTP_REQUEST` and wait for its `HTTP_RESPONSE`.
/// `request_id` correlates the reply; a mismatched id or any other reply type
/// fails closed. A `MSG_ERROR` reply surfaces its numeric code only, and one
/// carrying a mismatched request id fails closed. PING replies are bounded so
/// a peer cannot hold the request open indefinitely.
/// `session` is the connection's per-session frame sequence and `reasm` its
/// persistent reassembler, so a replayed frame is rejected across calls.
pub fn send_request<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    reasm: &mut Reassembler,
    session: &mut SendSeq,
    request_id: u32,
    req: &AuthorizedRequest,
) -> Result<HttpReply, IpcHttpError> {
    let mut encoded = req.to_ipc_http_request_body().map_err(|_| IpcHttpError::Auth)?;
    let wrote = protocol::write_message(writer, session, MSG_HTTP_REQUEST, request_id, &encoded);
    encoded.zeroize();
    wrote.map_err(|_| IpcHttpError::Write)?;
    let mut ping_replies = 0usize;
    let mut iterations = 0usize;
    loop {
        iterations += 1;
        if iterations > MAX_READ_ITERATIONS {
            return Err(IpcHttpError::PingLimit);
        }
        let msg = protocol::read_message(reader, reasm).map_err(|_| IpcHttpError::Read)?;
        match msg.msg_type {
            MSG_HTTP_RESPONSE => {
                if msg.request_id != request_id {
                    return Err(IpcHttpError::RequestIdMismatch);
                }
                if msg.body.len() < 2 {
                    return Err(IpcHttpError::BadResponse);
                }
                if msg.body.len() - 2 > crate::protocol::MAX_HTTP_RESPONSE_BODY {
                    return Err(IpcHttpError::BadResponse);
                }
                let status = u16::from_be_bytes([msg.body[0], msg.body[1]]);
                let body = Zeroizing::new(msg.body[2..].to_vec());
                drop(msg);
                return Ok(HttpReply { status, body });
            }
            MSG_ERROR => {
                if msg.request_id != request_id {
                    return Err(IpcHttpError::RequestIdMismatch);
                }
                let code = if msg.body.len() == 2 {
                    u16::from_be_bytes([msg.body[0], msg.body[1]])
                } else {
                    0
                };
                return Err(IpcHttpError::RemoteError(code));
            }
            MSG_PING => {
                // Keep the stream alive for a bounded number of peer pings.
                ping_replies += 1;
                if ping_replies > MAX_PING_REPLIES {
                    return Err(IpcHttpError::PingLimit);
                }
                let _ = protocol::write_message(writer, session, MSG_PONG, msg.request_id, &[]);
            }
            _ => return Err(IpcHttpError::BadResponse),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AccessToken, RequestAuth};
    use crate::protocol::{Reassembler, METHOD_GET, METHOD_POST};

    fn encode_reply(request_id: u32, status: u16, body: &[u8]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(2 + body.len());
        payload.extend_from_slice(&status.to_be_bytes());
        payload.extend_from_slice(body);
        let mut bytes = Vec::new();
        protocol::write_message(&mut bytes, &mut SendSeq::new(), MSG_HTTP_RESPONSE, request_id, &payload)
            .unwrap();
        bytes
    }

    #[test]
    fn unauthenticated_post_frames_request_and_reads_reply() {
        let req = AuthorizedRequest::build(
            METHOD_POST,
            "/_matrix/client/v3/login".to_string(),
            RequestAuth::Unauthenticated,
            br#"{"type":"m.login.password"}"#.to_vec(),
        )
        .unwrap();
        let reply_bytes = encode_reply(7, 200, br#"{"access_token":"t"}"#);
        let mut rd: &[u8] = &reply_bytes;
        let mut wr: Vec<u8> = Vec::new();
        let mut reply = send_request(&mut rd, &mut wr, &mut Reassembler::new(), &mut SendSeq::new(), 7, &req)
            .unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body(), br#"{"access_token":"t"}"#);
        assert!(reply.wipe_and_check());

        // The outbound stream is exactly one validated HTTP_REQUEST frame.
        let mut rr: &[u8] = &wr;
        let mut reasm = Reassembler::new();
        let msg = protocol::read_message(&mut rr, &mut reasm).unwrap();
        assert_eq!(msg.msg_type, MSG_HTTP_REQUEST);
        assert_eq!(msg.request_id, 7);
        // method(1) + auth_len(2)=0 + path_len(2) + path + empty auth + body
        assert_eq!(msg.body[0], METHOD_POST);
        assert_eq!(u16::from_be_bytes([msg.body[1], msg.body[2]]), 0);
        let path_len = u16::from_be_bytes([msg.body[3], msg.body[4]]) as usize;
        assert_eq!(&msg.body[5..5 + path_len], b"/_matrix/client/v3/login");
        assert_eq!(&msg.body[5 + path_len..], br#"{"type":"m.login.password"}"#);
    }

    #[test]
    fn authenticated_get_carries_exact_bearer_grant() {
        let token = AccessToken::parse("syt_cp3_test_token_1234").unwrap();
        let req = AuthorizedRequest::build(
            METHOD_GET,
            "/_matrix/client/v3/account/whoami".to_string(),
            RequestAuth::Bearer(&token),
            Vec::new(),
        )
        .unwrap();
        let reply_bytes = encode_reply(9, 200, br#"{"user_id":"@u:x"}"#);
        let mut rd: &[u8] = &reply_bytes;
        let mut wr: Vec<u8> = Vec::new();
        let reply = send_request(&mut rd, &mut wr, &mut Reassembler::new(), &mut SendSeq::new(), 9, &req)
            .unwrap();
        assert_eq!(reply.status, 200);
        let mut rr: &[u8] = &wr;
        let mut reasm = Reassembler::new();
        let msg = protocol::read_message(&mut rr, &mut reasm).unwrap();
        let auth_len = u16::from_be_bytes([msg.body[1], msg.body[2]]) as usize;
        let path_len = u16::from_be_bytes([msg.body[3], msg.body[4]]) as usize;
        let auth = &msg.body[5 + path_len..5 + path_len + auth_len];
        assert_eq!(auth, b"Bearer syt_cp3_test_token_1234");
    }

    #[test]
    fn mismatched_id_and_remote_error_fail_closed() {
        let req = AuthorizedRequest::build(
            METHOD_GET,
            "/_matrix/client/v3/account/whoami".to_string(),
            RequestAuth::Unauthenticated,
            Vec::new(),
        )
        .unwrap();
        // Wrong request id.
        let reply_bytes = encode_reply(42, 200, b"{}");
        let mut rd: &[u8] = &reply_bytes;
        let mut wr: Vec<u8> = Vec::new();
        assert_eq!(
            send_request(&mut rd, &mut wr, &mut Reassembler::new(), &mut SendSeq::new(), 7, &req).unwrap_err(),
            IpcHttpError::RequestIdMismatch
        );

        // MSG_ERROR with numeric code only.
        let mut err_bytes = Vec::new();
        protocol::write_message(&mut err_bytes, &mut SendSeq::new(), MSG_ERROR, 7, &4u16.to_be_bytes()).unwrap();
        let mut rd: &[u8] = &err_bytes;
        let mut wr: Vec<u8> = Vec::new();
        assert_eq!(
            send_request(&mut rd, &mut wr, &mut Reassembler::new(), &mut SendSeq::new(), 7, &req).unwrap_err(),
            IpcHttpError::RemoteError(4)
        );

        // An unexpected message type fails closed.
        let mut other = Vec::new();
        protocol::write_message(&mut other, &mut SendSeq::new(), MSG_PONG, 7, &[]).unwrap();
        let mut rd: &[u8] = &other;
        let mut wr: Vec<u8> = Vec::new();
        assert_eq!(
            send_request(&mut rd, &mut wr, &mut Reassembler::new(), &mut SendSeq::new(), 7, &req).unwrap_err(),
            IpcHttpError::BadResponse
        );
    }

    #[test]
    fn zeroizing_vec_wipes_contents() {
        let mut v = Zeroizing::new(vec![0xABu8; 64]);
        v.zeroize();
        assert!(v.iter().all(|b| *b == 0));
    }

    #[test]
    fn partial_reset_wipes_buffer() {
        // A multi-chunk HTTP_RESPONSE: after the first chunk the reassembler
        // holds a partial plaintext buffer.
        let mut payload = 200u16.to_be_bytes().to_vec();
        payload.resize(2 + protocol::MAX_CHUNK_DATA + 100, 0xAB);
        let frames = protocol::encode_message(MSG_HTTP_RESPONSE, 3, &mut SendSeq::new(), &payload).unwrap();
        assert!(frames.len() >= 2);
        let frame = protocol::read_frame(&mut frames[0].as_slice()).unwrap();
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
    }

    #[test]
    fn ping_flood_is_bounded_and_mismatched_error_fails_closed() {
        let req = AuthorizedRequest::build(
            METHOD_GET,
            "/_matrix/client/v3/account/whoami".to_string(),
            RequestAuth::Unauthenticated,
            Vec::new(),
        )
        .unwrap();

        // A PING flood is capped: at most MAX_PING_REPLIES PONGs, then fail.
        let mut stream = Vec::new();
        let mut seq = SendSeq::new();
        for id in 0..=MAX_PING_REPLIES {
            protocol::write_message(&mut stream, &mut seq, MSG_PING, id as u32, &[]).unwrap();
        }
        protocol::write_message(&mut stream, &mut seq, MSG_HTTP_RESPONSE, 7, &[0, 200]).unwrap();
        let mut rd: &[u8] = &stream;
        let mut wr = Vec::new();
        assert_eq!(
            send_request(
                &mut rd,
                &mut wr,
                &mut Reassembler::new(),
                &mut SendSeq::new(),
                7,
                &req
            )
            .unwrap_err(),
            IpcHttpError::PingLimit
        );
        let mut rr: &[u8] = &wr;
        let mut reasm = Reassembler::new();
        let first = protocol::read_message(&mut rr, &mut reasm).unwrap();
        assert_eq!(first.msg_type, MSG_HTTP_REQUEST);
        let mut pongs = 0usize;
        while let Ok(msg) = protocol::read_message(&mut rr, &mut reasm) {
            assert_eq!(msg.msg_type, MSG_PONG);
            pongs += 1;
        }
        assert_eq!(pongs, MAX_PING_REPLIES);

        // A few PINGs followed by the matching response still succeed.
        let mut stream = Vec::new();
        let mut seq = SendSeq::new();
        for id in 0..3 {
            protocol::write_message(&mut stream, &mut seq, MSG_PING, id, &[]).unwrap();
        }
        protocol::write_message(&mut stream, &mut seq, MSG_HTTP_RESPONSE, 7, &[0, 200]).unwrap();
        let mut rd: &[u8] = &stream;
        let mut wr = Vec::new();
        let reply = send_request(
            &mut rd,
            &mut wr,
            &mut Reassembler::new(),
            &mut SendSeq::new(),
            7,
            &req,
        )
        .unwrap();
        assert_eq!(reply.status, 200);

        // MSG_ERROR with a mismatched request id fails closed, even when a
        // valid response follows.
        let mut stream = Vec::new();
        let mut seq = SendSeq::new();
        protocol::write_message(&mut stream, &mut seq, MSG_ERROR, 8, &4u16.to_be_bytes()).unwrap();
        protocol::write_message(&mut stream, &mut seq, MSG_HTTP_RESPONSE, 7, &[0, 200]).unwrap();
        let mut rd: &[u8] = &stream;
        let mut wr = Vec::new();
        assert_eq!(
            send_request(
                &mut rd,
                &mut wr,
                &mut Reassembler::new(),
                &mut SendSeq::new(),
                7,
                &req
            )
            .unwrap_err(),
            IpcHttpError::RequestIdMismatch
        );
    }
}

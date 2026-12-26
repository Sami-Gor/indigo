//! Bounded HTTP/1.x response parsing for indigo-net. Redirects (any 3xx,
//! e.g. 302 to 127.0.0.1 or 169.254.169.254) are REFUSED: the Location header
//! is reported for logging only and is never followed or re-resolved.
#![forbid(unsafe_code)]
use std::fmt;
use std::io::{ErrorKind, Read};
use std::time::Instant;

use zeroize::Zeroizing;

pub const MAX_HTTP_RESPONSE: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    TooLarge(usize),
    NoHeaderTerminator,
    NoStatusLine,
    StatusLineNotUtf8,
    BadStatusLine,
    UnexpectedVersion,
    Redirect {
        status: u16,
        location: Option<String>,
    },
    BodyTooLarge {
        len: usize,
        max: usize,
    },
    BadHeader,
    HeaderName,
    BadContentLength,
    DuplicateContentLength,
    BadTransferEncoding,
    TransferEncodingWithContentLength,
    BadChunked,
    UnexpectedEof,
    Timeout,
    ReadFailed,
}

impl HttpError {
    /// Stable non-secret error code.
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpError::TooLarge(_) => "http_too_large",
            HttpError::NoHeaderTerminator => "http_no_header_terminator",
            HttpError::NoStatusLine => "http_no_status_line",
            HttpError::StatusLineNotUtf8 => "http_status_not_utf8",
            HttpError::BadStatusLine => "http_bad_status_line",
            HttpError::UnexpectedVersion => "http_unexpected_version",
            HttpError::Redirect { .. } => "http_redirect_refused",
            HttpError::BodyTooLarge { .. } => "http_body_too_large",
            HttpError::BadHeader => "http_bad_header",
            HttpError::HeaderName => "http_header_name",
            HttpError::BadContentLength => "http_bad_content_length",
            HttpError::DuplicateContentLength => "http_duplicate_content_length",
            HttpError::BadTransferEncoding => "http_bad_transfer_encoding",
            HttpError::TransferEncodingWithContentLength => "http_te_with_content_length",
            HttpError::BadChunked => "http_bad_chunked",
            HttpError::UnexpectedEof => "http_tls_unexpected_eof",
            HttpError::Timeout => "http_timeout",
            HttpError::ReadFailed => "http_read_failed",
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::TooLarge(n) => write!(f, "response exceeds cap (len={n})"),
            HttpError::NoHeaderTerminator => write!(f, "no HTTP header terminator"),
            HttpError::NoStatusLine => write!(f, "no HTTP status line"),
            HttpError::StatusLineNotUtf8 => write!(f, "status line not UTF-8"),
            HttpError::BadStatusLine => write!(f, "bad HTTP status line"),
            HttpError::UnexpectedVersion => write!(f, "unexpected HTTP version"),
            HttpError::Redirect { status, location } => match location {
                Some(l) => write!(f, "redirect refused status={status} location={l}"),
                None => write!(f, "redirect refused status={status}"),
            },
            HttpError::BodyTooLarge { len, max } => {
                write!(f, "body length {len} exceeds cap {max}")
            }
            HttpError::BadHeader => write!(f, "malformed HTTP header"),
            HttpError::HeaderName => write!(f, "invalid HTTP header name"),
            HttpError::BadContentLength => {
                write!(f, "malformed or incomplete Content-Length body")
            }
            HttpError::DuplicateContentLength => write!(f, "duplicate Content-Length header"),
            HttpError::BadTransferEncoding => {
                write!(f, "malformed or unsupported Transfer-Encoding")
            }
            HttpError::TransferEncodingWithContentLength => {
                write!(f, "Transfer-Encoding with Content-Length is not allowed")
            }
            HttpError::BadChunked => write!(f, "malformed chunked response body"),
            HttpError::UnexpectedEof => {
                write!(
                    f,
                    "TLS connection closed without close_notify before body framing completed"
                )
            }
            HttpError::Timeout => write!(f, "response deadline exceeded"),
            HttpError::ReadFailed => write!(f, "response read failed"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub content_type: Option<String>,
    /// Decoded response body; wiped on Drop.
    pub body: Zeroizing<Vec<u8>>,
}

/// Parsed `HTTP_REQUEST` IPC body fields. `auth` (bearer grant) and `payload`
/// (request body, e.g. login password / ciphertext) are zeroizing buffers.
pub struct ParsedHttpRequest {
    pub method: u8,
    pub path: String,
    pub auth: Zeroizing<Vec<u8>>,
    pub payload: Zeroizing<Vec<u8>>,
}

/// Parse the bounded `HTTP_REQUEST` IPC body layout:
/// `method u8 || auth_len u16 || path_len u16 || path || auth || body`.
/// Lengths are checked before allocating; the auth and payload copies are
/// returned in zeroizing buffers.
pub fn parse_request_body(body: &[u8]) -> Result<ParsedHttpRequest, &'static str> {
    if body.len() < 5 {
        return Err("HTTP_REQUEST shorter than header");
    }
    let method = body[0];
    let auth_len = u16::from_be_bytes([body[1], body[2]]) as usize;
    let path_len = u16::from_be_bytes([body[3], body[4]]) as usize;
    if auth_len > crate::protocol::MAX_TOKEN
        || path_len == 0
        || path_len > crate::protocol::MAX_PATH
    {
        return Err("HTTP_REQUEST field length");
    }
    let fixed = 5 + auth_len + path_len;
    if body.len() < fixed {
        return Err("HTTP_REQUEST truncated");
    }
    let path = std::str::from_utf8(&body[5..5 + path_len])
        .map_err(|_| "HTTP_REQUEST path not utf8")?
        .to_string();
    let auth = Zeroizing::new(body[5 + path_len..fixed].to_vec());
    let payload = Zeroizing::new(body[fixed..].to_vec());
    Ok(ParsedHttpRequest {
        method,
        path,
        auth,
        payload,
    })
}

/// Read a bounded HTTP response from `reader` until EOF, distinguishing a
/// clean EOF (`Ok(0)`, e.g. TLS close_notify) from an unexpected transport EOF
/// (`UnexpectedEof`, e.g. TCP closed without TLS close_notify), then parse it
/// with the strict response parser. Timeouts and other I/O errors map to
/// static `HttpError` codes; no raw response bytes are ever logged.
pub fn read_and_parse_response<R: Read>(
    reader: &mut R,
    max_raw: usize,
    max_body: usize,
    deadline: Instant,
) -> Result<HttpResponse, HttpError> {
    let mut raw = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new([0u8; 4096]);
    let eof_clean;
    loop {
        if Instant::now() >= deadline {
            return Err(HttpError::Timeout);
        }
        match reader.read(&mut buf[..]) {
            Ok(0) => {
                eof_clean = true;
                break;
            }
            Ok(n) => {
                let new_len = raw
                    .len()
                    .checked_add(n)
                    .ok_or(HttpError::TooLarge(usize::MAX))?;
                if new_len > max_raw {
                    return Err(HttpError::TooLarge(new_len));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                eof_clean = false;
                break;
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(HttpError::Timeout);
            }
            Err(_) => return Err(HttpError::ReadFailed),
        }
    }
    parse_response_bounded(raw.as_slice(), max_raw, max_body, eof_clean)
}

/// Parse a complete raw HTTP/1.x response (assuming a clean transport EOF).
/// `max_body` bounds the decoded body; the raw response is bounded by
/// [`MAX_HTTP_RESPONSE`]. Any 3xx status is a redirect error, never followed.
pub fn parse_response(raw: &[u8], max_body: usize) -> Result<HttpResponse, HttpError> {
    parse_response_bounded(raw, MAX_HTTP_RESPONSE, max_body, true)
}

/// Parse a raw HTTP/1.x response with an explicit transport EOF flag.
/// `eof_clean == false` means the underlying TLS stream ended without
/// close_notify: close-delimited responses fail closed with
/// [`HttpError::UnexpectedEof`], while Content-Length / chunked responses are
/// still accepted only when their own framing is complete and exact.
pub fn parse_response_with_eof(
    raw: &[u8],
    max_body: usize,
    eof_clean: bool,
) -> Result<HttpResponse, HttpError> {
    parse_response_bounded(raw, MAX_HTTP_RESPONSE, max_body, eof_clean)
}

pub fn parse_response_bounded(
    raw: &[u8],
    max_raw: usize,
    max_body: usize,
    eof_clean: bool,
) -> Result<HttpResponse, HttpError> {
    if raw.len() > max_raw {
        return Err(HttpError::TooLarge(raw.len()));
    }
    if raw.is_empty() && !eof_clean {
        return Err(HttpError::UnexpectedEof);
    }
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(HttpError::NoHeaderTerminator)?;
    let header_block = &raw[..header_end];
    if header_block.is_empty() {
        return Err(HttpError::NoStatusLine);
    }
    let mut lines = header_block.split(|&b| b == b'\n').peekable();
    let first_raw = lines.next().ok_or(HttpError::NoStatusLine)?;
    if lines.peek().is_some() && !first_raw.ends_with(b"\r") {
        return Err(HttpError::BadStatusLine);
    }
    let status_line = first_raw.strip_suffix(b"\r").unwrap_or(first_raw);
    if status_line.contains(&b'\r') {
        return Err(HttpError::BadStatusLine);
    }
    let status_line = std::str::from_utf8(status_line).map_err(|_| HttpError::StatusLineNotUtf8)?;
    if status_line
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(HttpError::BadStatusLine);
    }
    let (proto, rest) = status_line
        .split_once(' ')
        .ok_or(HttpError::BadStatusLine)?;
    if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
        return Err(HttpError::UnexpectedVersion);
    }
    let code_str = match rest.split_once(' ') {
        Some((code, _reason)) => code,
        None => rest,
    };
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::BadStatusLine);
    }
    let status: u16 = code_str.parse().map_err(|_| HttpError::BadStatusLine)?;
    if status < 100 {
        return Err(HttpError::BadStatusLine);
    }

    let mut location = None;
    let mut content_type = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    while let Some(raw_line) = lines.next() {
        let last = lines.peek().is_none();
        let line = match raw_line.strip_suffix(b"\r") {
            Some(line) => line,
            None if last => raw_line,
            None => return Err(HttpError::BadHeader),
        };
        if line.is_empty() || line.contains(&b'\r') {
            return Err(HttpError::BadHeader);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(HttpError::BadHeader)?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_token(b)) {
            return Err(HttpError::HeaderName);
        }
        let value = trim_ows(&line[colon + 1..]);
        if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(HttpError::BadHeader);
        }
        if name.eq_ignore_ascii_case(b"location") {
            if location.is_none() {
                let value = std::str::from_utf8(value).map_err(|_| HttpError::BadHeader)?;
                location = Some(value.to_string());
            }
        } else if name.eq_ignore_ascii_case(b"content-type") {
            if content_type.is_none() {
                let value = std::str::from_utf8(value).map_err(|_| HttpError::BadHeader)?;
                content_type = Some(value.to_string());
            }
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() {
                return Err(HttpError::DuplicateContentLength);
            }
            if value.is_empty() || !value.iter().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::BadContentLength);
            }
            let text = std::str::from_utf8(value).map_err(|_| HttpError::BadContentLength)?;
            let parsed = text
                .parse::<usize>()
                .map_err(|_| HttpError::BadContentLength)?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(HttpError::BadTransferEncoding);
            }
            chunked = true;
        }
    }
    if chunked && content_length.is_some() {
        return Err(HttpError::TransferEncodingWithContentLength);
    }
    if (300..400).contains(&status) {
        // Never follow: report the redirect so the caller can fail closed.
        return Err(HttpError::Redirect { status, location });
    }
    let raw_body = &raw[header_end + 4..];
    let decoded: Zeroizing<Vec<u8>> = if chunked {
        if raw_body.is_empty() && !eof_clean {
            return Err(HttpError::UnexpectedEof);
        }
        decode_chunked(raw_body, max_body)?
    } else if let Some(cl) = content_length {
        if raw_body.len() != cl {
            return Err(HttpError::BadContentLength);
        }
        if cl > max_body {
            return Err(HttpError::BodyTooLarge {
                len: cl,
                max: max_body,
            });
        }
        let mut out = Zeroizing::new(Vec::with_capacity(cl));
        out.extend_from_slice(raw_body);
        out
    } else {
        if !eof_clean {
            return Err(HttpError::UnexpectedEof);
        }
        if raw_body.len() > max_body {
            return Err(HttpError::BodyTooLarge {
                len: raw_body.len(),
                max: max_body,
            });
        }
        Zeroizing::new(raw_body.to_vec())
    };
    if decoded.len() > max_body {
        return Err(HttpError::BodyTooLarge {
            len: decoded.len(),
            max: max_body,
        });
    }
    Ok(HttpResponse {
        status,
        location,
        content_type,
        body: decoded,
    })
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let Some((first, rest)) = v.split_first() {
        if *first == b' ' || *first == b'\t' {
            v = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = v.split_last() {
        if *last == b' ' || *last == b'\t' {
            v = rest;
        } else {
            break;
        }
    }
    v
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    if start > buf.len() {
        return None;
    }
    buf[start..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| start + i)
}

/// Decode a bounded `Transfer-Encoding: chunked` body (strict chunk syntax:
/// hex size, CRLF, data, CRLF; a zero-size chunk followed by optional trailer
/// lines and the terminating CRLF ends the body). Never exceeds `max_body`
/// bytes. The decoded buffer is zeroized on Drop.
pub fn decode_chunked(body: &[u8], max_body: usize) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut pos = 0usize;
    loop {
        let line_end = find_crlf(body, pos).ok_or(HttpError::BadChunked)?;
        let line = &body[pos..line_end];
        if line.is_empty() || line.contains(&b'\r') || line.contains(&b'\n') || !line.is_ascii() {
            return Err(HttpError::BadChunked);
        }
        let hex = match line.iter().position(|&b| b == b';') {
            Some(i) => &line[..i],
            None => line,
        };
        if hex.is_empty() || hex.len() > 16 || !hex.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpError::BadChunked);
        }
        let hex = std::str::from_utf8(hex).map_err(|_| HttpError::BadChunked)?;
        let size = usize::from_str_radix(hex, 16).map_err(|_| HttpError::BadChunked)?;
        pos = line_end
            .checked_add(2)
            .filter(|&p| p <= body.len())
            .ok_or(HttpError::BadChunked)?;
        if size == 0 {
            // Require the terminating CRLF (with optional strict trailer
            // headers) after the zero-size chunk line.
            loop {
                let trailer_end = find_crlf(body, pos).ok_or(HttpError::BadChunked)?;
                let trailer = &body[pos..trailer_end];
                if trailer.contains(&b'\r') || trailer.contains(&b'\n') {
                    return Err(HttpError::BadChunked);
                }
                pos = trailer_end
                    .checked_add(2)
                    .filter(|&p| p <= body.len())
                    .ok_or(HttpError::BadChunked)?;
                if trailer.is_empty() {
                    if pos != body.len() {
                        return Err(HttpError::BadChunked);
                    }
                    return Ok(out);
                }
                if !trailer.contains(&b':') {
                    return Err(HttpError::BadChunked);
                }
            }
        }
        let end = pos.checked_add(size).ok_or(HttpError::BadChunked)?;
        if end > body.len() {
            return Err(HttpError::BadChunked);
        }
        let new_len = out.len().checked_add(size).ok_or(HttpError::BodyTooLarge {
            len: usize::MAX,
            max: max_body,
        })?;
        if new_len > max_body {
            return Err(HttpError::BodyTooLarge {
                len: new_len,
                max: max_body,
            });
        }
        out.extend_from_slice(&body[pos..end]);
        pos = end;
        let crlf_end = pos.checked_add(2).ok_or(HttpError::BadChunked)?;
        if body.get(pos..crlf_end) != Some(b"\r\n".as_slice()) {
            return Err(HttpError::BadChunked);
        }
        pos = crlf_end;
    }
}

/// Request-head builder errors (static, never echo the token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBuildError {
    BadMethod,
    BadPath,
    BadHost,
    BodyTooLarge(usize),
    EmptyBearerToken,
    BadBearerToken,
    HeadTooLarge(usize),
}

/// Bounded HTTP/1.1 request-head builder with an explicit bearer-token check.
/// `auth_grant` is the exact `Authorization` header value; it must be
/// `Bearer <non-empty visible-ASCII token>` bounded by `MAX_TOKEN` (1024).
/// `Some(b"Bearer ")`, whitespace tokens, CR/LF/control bytes and empty
/// tokens are rejected before any head bytes are produced (never emits
/// `Authorization: Bearer `). `None` means an explicitly unauthenticated
/// request and emits no `Authorization` header at all.
pub fn build_request_head(
    method: &str,
    path: &str,
    host: &str,
    auth_grant: Option<&[u8]>,
    body_len: usize,
) -> Result<Zeroizing<String>, RequestBuildError> {
    if !matches!(method, "GET" | "POST" | "PUT") {
        return Err(RequestBuildError::BadMethod);
    }
    if path.is_empty()
        || path.len() > 256
        || !path.starts_with('/')
        || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(RequestBuildError::BadPath);
    }
    if host.is_empty() || host.len() > 255 || !host.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(RequestBuildError::BadHost);
    }
    if body_len > 64 * 1024 {
        return Err(RequestBuildError::BodyTooLarge(body_len));
    }
    let authorization = match auth_grant {
        None => None,
        Some(grant) => {
            if grant.len() > crate::protocol::MAX_TOKEN {
                return Err(RequestBuildError::BadBearerToken);
            }
            let token = grant
                .strip_prefix(b"Bearer ")
                .ok_or(RequestBuildError::BadBearerToken)?;
            if token.is_empty() {
                return Err(RequestBuildError::EmptyBearerToken);
            }
            if !token.iter().all(|b| (0x21..=0x7e).contains(b)) {
                return Err(RequestBuildError::BadBearerToken);
            }
            // Constructed from validated ASCII only; no CR/LF/control bytes.
            let auth = std::str::from_utf8(grant).map_err(|_| RequestBuildError::BadBearerToken)?;
            Some(Zeroizing::new(auth.to_string()))
        }
    };
    let mut head = Zeroizing::new(String::new());
    head.push_str(method);
    head.push(' ');
    head.push_str(path);
    head.push_str(" HTTP/1.1\r\nHost: ");
    head.push_str(host);
    head.push_str("\r\nUser-Agent: indigo-net/0.2\r\nAccept: application/json\r\n");
    if let Some(auth) = &authorization {
        // Only a validated `Bearer <non-empty token>` reaches this line.
        head.push_str("Authorization: ");
        head.push_str(auth);
        head.push_str("\r\n");
    }
    head.push_str("Content-Type: application/json\r\nContent-Length: ");
    head.push_str(&body_len.to_string());
    head.push_str("\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n");
    if head.len() > 2048 {
        return Err(RequestBuildError::HeadTooLarge(head.len()));
    }
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn request_head_rejects_empty_and_whitespace_bearer_tokens() {
        // Explicitly unauthenticated: no Authorization header at all.
        let head = build_request_head("GET", "/_matrix/client/versions", "indigo.invalid", None, 0)
            .unwrap();
        assert!(!head.contains("Authorization:"));
        assert!(head.starts_with("GET /_matrix/client/versions HTTP/1.1\r\n"));
        // Valid bearer grant: exact one header line, no CR/LF injection.
        let head = build_request_head(
            "POST",
            "/_matrix/client/v3/keys/upload",
            "indigo.invalid",
            Some(b"Bearer cp2-token-abc"),
            2,
        )
        .unwrap();
        assert!(head.contains("Authorization: Bearer cp2-token-abc\r\n"));
        assert_eq!(head.matches("Authorization:").count(), 1);
        // Empty / whitespace / control / malformed grants fail hard before a
        // head is produced (no `Authorization: Bearer ` ever emitted).
        for bad in [
            &b""[..],
            &b"Bearer"[..],
            &b"Bearer "[..],
            &b"Bearer  "[..],
            &b"Bearer   \t"[..],
            &b"Bearer \r\n"[..],
            &b"Bearer tok en"[..],
            &b"Bearer tok\r\nX-Injected: 1"[..],
            &b"Bearer tok\nX-Injected: 1"[..],
            &b"Bearer tok\0"[..],
            &b"Bearer tok\x7f"[..],
            &b"Bearer t\xc3\xb6k"[..],
            &b"basic dG9r"[..],
        ] {
            let err = build_request_head(
                "POST",
                "/_matrix/client/v3/keys/upload",
                "indigo.invalid",
                Some(bad),
                2,
            );
            assert!(
                err.is_err(),
                "must reject Authorization grant {:?}",
                String::from_utf8_lossy(bad)
            );
            match err {
                Err(RequestBuildError::EmptyBearerToken)
                | Err(RequestBuildError::BadBearerToken) => {}
                other => panic!(
                    "unexpected result for {:?}: {other:?}",
                    String::from_utf8_lossy(bad)
                ),
            }
        }
        // Length caps: 1017-token (Bearer + 1017 = 1024) accepted; larger rejected.
        let ok = format!("Bearer {}", "a".repeat(1024 - "Bearer ".len()));
        assert!(build_request_head("POST", "/x", "h", Some(ok.as_bytes()), 0).is_ok());
        let too_long = format!("Bearer {}", "a".repeat(1024));
        assert_eq!(
            build_request_head("POST", "/x", "h", Some(too_long.as_bytes()), 0),
            Err(RequestBuildError::BadBearerToken)
        );
    }

    fn raw(status: u16, headers: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status} X\r\n{headers}Connection: close\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn accepts_plain_200() {
        let body = "{\"versions\":[\"v1.1\"]}";
        let r = raw(200, "Content-Type: application/json\r\n", body);
        let got = parse_response(&r, 64 * 1024).unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(got.body.as_slice(), body.as_bytes());
        assert_eq!(got.location, None);
    }

    #[test]
    fn refuses_redirects_and_never_follows_them() {
        for (status, target) in [
            (301u16, "http://127.0.0.1/admin"),
            (302, "http://127.0.0.1:8080/secret"),
            (302, "http://169.254.169.254/latest/meta-data/"),
            (303, "https://169.254.169.254/"),
            (307, "http://127.0.0.1/"),
            (308, "http://[::1]/"),
            (302, "https://matrix.org/elsewhere"),
        ] {
            let r = raw(status, &format!("Location: {target}\r\n"), "redirect body");
            let err = parse_response(&r, 64 * 1024).unwrap_err();
            match err {
                HttpError::Redirect {
                    status: got,
                    location,
                } => {
                    assert_eq!(got, status, "{target}");
                    assert_eq!(location.as_deref(), Some(target));
                }
                other => panic!("expected redirect refusal for {target}, got {other:?}"),
            }
        }
        // lowercase/mixed-case Location is still recognised and refused.
        let r = raw(302, "location: http://127.0.0.1/\r\n", "");
        assert!(matches!(
            parse_response(&r, 64 * 1024),
            Err(HttpError::Redirect {
                status: 302,
                location: Some(_)
            })
        ));
        // A redirect without a Location header is still refused.
        let r = raw(302, "", "");
        assert!(matches!(
            parse_response(&r, 64 * 1024),
            Err(HttpError::Redirect {
                status: 302,
                location: None
            })
        ));
    }

    #[test]
    fn handles_content_length_and_chunked_bodies() {
        // Content-Length must match the supplied body exactly.
        let r = raw(200, "Content-Length: 2\r\n", "{}");
        let got = parse_response(&r, 64).unwrap();
        assert_eq!(got.body.as_slice(), b"{}");
        let r = raw(200, "Content-Length: 2\r\n", "{}trailing");
        assert_eq!(
            parse_response(&r, 64).unwrap_err(),
            HttpError::BadContentLength
        );
        // Short Content-Length fails closed.
        let r = raw(200, "Content-Length: 10\r\n", "{}");
        assert_eq!(
            parse_response(&r, 64).unwrap_err(),
            HttpError::BadContentLength
        );
        // Chunked transfer-encoding is decoded strictly.
        let chunked = "7\r\n{\"a\":1}\r\n1\r\n \r\n0\r\n\r\n";
        let r = raw(200, "Transfer-Encoding: chunked\r\n", chunked);
        let got = parse_response(&r, 64).unwrap();
        assert_eq!(got.body.as_slice(), b"{\"a\":1} ");
        // Oversize chunked body is bounded.
        let big = format!("10\r\n{}\r\n0\r\n\r\n", "a".repeat(16));
        let r = raw(200, "Transfer-Encoding: chunked\r\n", &big);
        assert!(matches!(
            parse_response(&r, 8),
            Err(HttpError::BodyTooLarge { .. })
        ));
        // Malformed chunks fail closed.
        for bad in ["zz\r\n", "5\r\nab"] {
            let r = raw(200, "Transfer-Encoding: chunked\r\n", bad);
            assert_eq!(
                parse_response(&r, 64).unwrap_err(),
                HttpError::BadChunked,
                "{bad:?}"
            );
        }
        // A chunk with extension parameters is accepted.
        let ext = "1;foo=bar\r\na\r\n0\r\n\r\n";
        let r = raw(200, "Transfer-Encoding: chunked\r\n", ext);
        assert_eq!(parse_response(&r, 64).unwrap().body.as_slice(), b"a");
    }

    #[test]
    fn chunked_size_overflow_and_near_max_are_rejected_without_panic() {
        // 16 hex digits is the largest chunk-size field the parser accepts.
        for header in [
            "ffffffffffffffff",
            "fffffffffffffff0",
            "7fffffffffffffff",
            "1000000000000000",
        ] {
            let body = format!("{header}\r\n");
            assert_eq!(
                decode_chunked(body.as_bytes(), 64).unwrap_err(),
                HttpError::BadChunked,
                "{header}"
            );
            let r = raw(200, "Transfer-Encoding: chunked\r\n", &body);
            assert_eq!(
                parse_response(&r, 64).unwrap_err(),
                HttpError::BadChunked,
                "{header}"
            );
        }
        // A chunk larger than the remaining buffer is rejected (never sliced).
        assert_eq!(
            decode_chunked(b"10\r\nshort\r\n", 64).unwrap_err(),
            HttpError::BadChunked
        );
        // A chunk larger than max_body is rejected even when present in the body.
        let over_max = format!("10\r\n{}\r\n0\r\n\r\n", "a".repeat(16));
        assert!(matches!(
            decode_chunked(over_max.as_bytes(), 8),
            Err(HttpError::BodyTooLarge { .. })
        ));
    }

    #[test]
    fn chunked_multi_chunk_body_still_decodes() {
        let body = "5\r\nhello\r\n6\r\n world\r\n3\r\n!!!\r\n0\r\n\r\n";
        let got = decode_chunked(body.as_bytes(), 64).unwrap();
        assert_eq!(got.as_slice(), b"hello world!!!");
        let r = raw(200, "Transfer-Encoding: chunked\r\n", body);
        let got = parse_response(&r, 64).unwrap();
        assert_eq!(got.body.as_slice(), b"hello world!!!");
    }

    #[test]
    fn declared_content_length_truncated_by_early_eof_is_an_error() {
        // A declared Content-Length that is not fully delivered (early EOF or
        // short read) MUST hard-error: never accept the short body as complete.
        for (declared, got) in [(100usize, "{}"), (5, "{}"), (1, ""), (2, "x")] {
            let r = raw(200, &format!("Content-Length: {declared}\r\n"), got);
            assert_eq!(
                parse_response(&r, 4096).unwrap_err(),
                HttpError::BadContentLength,
                "declared={declared} got={got:?}"
            );
        }
        // Exact Content-Length still parses cleanly.
        let r = raw(200, "Content-Length: 2\r\n", "{}");
        assert_eq!(parse_response(&r, 4096).unwrap().body.as_slice(), b"{}");
        // A truncated chunked body (no terminating zero-size chunk, or a
        // chunk cut short) must hard-error too.
        for body in ["5\r\nhello\r\n3\r\nabc", "5\r\nhel", "5\r\nhello\r\n"] {
            let r = raw(200, "Transfer-Encoding: chunked\r\n", body);
            assert_eq!(
                parse_response(&r, 4096).unwrap_err(),
                HttpError::BadChunked,
                "body={body:?}"
            );
        }
    }

    #[test]
    fn enforces_bounds_and_protocol() {
        let r = raw(200, "", &"x".repeat(33));
        assert!(matches!(
            parse_response(&r, 32),
            Err(HttpError::BodyTooLarge { len: 33, max: 32 })
        ));
        let huge = vec![b'x'; MAX_HTTP_RESPONSE + 1];
        assert!(matches!(
            parse_response(&huge, 64 * 1024),
            Err(HttpError::TooLarge(_))
        ));
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\n", 64),
            Err(HttpError::NoHeaderTerminator)
        );
        let r = b"NOTHTTP 200 OK\r\n\r\n".to_vec();
        assert_eq!(parse_response(&r, 64), Err(HttpError::UnexpectedVersion));
        let r = b"HTTP/1.1 abc OK\r\n\r\n".to_vec();
        assert_eq!(parse_response(&r, 64), Err(HttpError::BadStatusLine));
        let r = b"HTTP/1.1 200 \xff\r\n\r\n".to_vec();
        assert_eq!(parse_response(&r, 64), Err(HttpError::StatusLineNotUtf8));
    }

    #[test]
    fn request_head_and_response_buffers_are_zeroizing_and_wipe() {
        let mut head = build_request_head(
            "POST",
            "/_matrix/client/v3/login",
            "indigo.invalid",
            Some(b"Bearer head-token-canary"),
            2,
        )
        .unwrap();
        assert!(head.contains("Bearer head-token-canary"));
        head.zeroize();
        assert!(
            head.as_bytes().iter().all(|&b| b == 0),
            "request head must wipe"
        );

        let r = raw(200, "Content-Length: 21\r\n", "token=response-canary");
        let mut got = parse_response(&r, 64).unwrap();
        assert_eq!(got.body.as_slice(), b"token=response-canary");
        got.body.zeroize();
        assert!(got.body.iter().all(|&b| b == 0), "response body must wipe");
    }

    #[test]
    fn parsed_request_body_fields_are_zeroizing_and_wipe() {
        let auth = b"Bearer parser-token-canary";
        let body_text: &[u8] = br#"{"password":"pw-parser-canary"}"#;
        let path = b"/_matrix/client/v3/login";
        let mut raw_body = Vec::new();
        raw_body.push(crate::protocol::METHOD_POST);
        raw_body.extend_from_slice(&(auth.len() as u16).to_be_bytes());
        raw_body.extend_from_slice(&(path.len() as u16).to_be_bytes());
        raw_body.extend_from_slice(path);
        raw_body.extend_from_slice(auth);
        raw_body.extend_from_slice(body_text);

        let mut parsed = parse_request_body(&raw_body).unwrap();
        assert_eq!(parsed.method, crate::protocol::METHOD_POST);
        assert_eq!(parsed.path, "/_matrix/client/v3/login");
        assert_eq!(parsed.auth.as_slice(), auth);
        assert_eq!(parsed.payload.as_slice(), body_text);
        parsed.auth.zeroize();
        parsed.payload.zeroize();
        assert!(parsed.auth.iter().all(|&b| b == 0), "auth must wipe");
        assert!(parsed.payload.iter().all(|&b| b == 0), "payload must wipe");

        // Lengths are checked before allocation/copy; malformed layouts fail.
        for bad in [
            &b""[..],
            &b"\x02"[..],
            &b"\x02\x00\x00\x00\x01"[..],
            &b"\x02\x04\x01\x00\x01/"[..],
            &b"\x02\x00\x00\x00\x01\xff"[..],
        ] {
            assert!(parse_request_body(bad).is_err());
        }
    }

    #[test]
    fn accepts_only_exact_http_versions_and_three_digit_status() {
        for raw in [
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n".to_vec(),
        ] {
            assert_eq!(parse_response(&raw, 64).unwrap().status, 200);
        }
        for raw in [
            b"HTTP/1.10 200 OK\r\n\r\n".to_vec(),
            b"HTTP/1.1x 200 OK\r\n\r\n".to_vec(),
            b"HTTP/2.0 200 OK\r\n\r\n".to_vec(),
            b"HTTP/2 200 OK\r\n\r\n".to_vec(),
            b"HTTP/1 200 OK\r\n\r\n".to_vec(),
        ] {
            assert_eq!(parse_response(&raw, 64), Err(HttpError::UnexpectedVersion));
        }
        for raw in [
            b"HTTP/1.1 20 OK\r\n\r\n".to_vec(),
            b"HTTP/1.1 2000 OK\r\n\r\n".to_vec(),
            b"HTTP/1.1 20a OK\r\n\r\n".to_vec(),
            b"HTTP/1.1 +20 OK\r\n\r\n".to_vec(),
            b"HTTP/1.1 099 OK\r\n\r\n".to_vec(),
            b"HTTP/1.1 000 OK\r\n\r\n".to_vec(),
        ] {
            assert_eq!(parse_response(&raw, 64), Err(HttpError::BadStatusLine));
        }
    }

    #[test]
    fn rejects_duplicate_or_conflicting_content_length() {
        for headers in [
            "Content-Length: 2\r\nContent-Length: 2\r\n",
            "Content-Length: 2\r\nContent-Length: 3\r\n",
            "content-length: 0\r\nContent-Length: 0\r\n",
        ] {
            let r = raw(200, headers, "{}");
            assert_eq!(
                parse_response(&r, 64),
                Err(HttpError::DuplicateContentLength),
                "{headers:?}"
            );
        }
        for value in [
            "",
            "abc",
            "-1",
            "+2",
            "2 2",
            "2, 2",
            "184467440737095516160",
        ] {
            let r = raw(200, &format!("Content-Length: {value}\r\n"), "{}");
            assert_eq!(
                parse_response(&r, 64),
                Err(HttpError::BadContentLength),
                "Content-Length={value:?}"
            );
        }
    }

    #[test]
    fn rejects_transfer_encoding_with_content_length_and_bad_te() {
        for headers in [
            "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n",
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
            "transfer-encoding: CHUNKED\r\ncontent-length: 0\r\n",
        ] {
            let r = raw(200, headers, "{}");
            assert_eq!(
                parse_response(&r, 64),
                Err(HttpError::TransferEncodingWithContentLength),
                "{headers:?}"
            );
        }
        for value in [
            "gzip",
            "identity",
            "chunked, gzip",
            "chunked\r\nTransfer-Encoding: chunked",
        ] {
            let r = raw(200, &format!("Transfer-Encoding: {value}\r\n"), "0\r\n\r\n");
            assert!(
                matches!(
                    parse_response(&r, 64),
                    Err(HttpError::BadTransferEncoding) | Err(HttpError::BadHeader)
                ),
                "Transfer-Encoding={value:?}"
            );
        }
        let r = raw(200, "Transfer-Encoding: chunked\r\n", "0\r\n\r\n");
        assert_eq!(parse_response(&r, 64).unwrap().body.as_slice(), b"");
    }

    #[test]
    fn rejects_malformed_header_lines_and_injection() {
        for raw in [
            b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\n: value\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\n Bad: x\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nX: a\nY: b\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nX: a\rY: b\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n".to_vec(),
        ] {
            let err = parse_response(&raw, 64).unwrap_err();
            assert!(
                matches!(
                    err,
                    HttpError::BadHeader | HttpError::HeaderName | HttpError::BadStatusLine
                ),
                "raw={:?} err={err:?}",
                String::from_utf8_lossy(&raw)
            );
        }
    }

    #[test]
    fn chunked_requires_terminating_zero_chunk_and_crlf() {
        for (body, ok) in [
            ("0\r\n\r\n", true),
            ("5\r\nhello\r\n0\r\n\r\n", true),
            ("0\r\nX-Trailer: 1\r\n\r\n", true),
            ("5\r\nhello\r\n0\r\n", false),
            ("5\r\nhello\r\n0", false),
            ("5\r\nhello\r\n", false),
            ("0\r\n", false),
            ("0\r\n\r\njunk", false),
        ] {
            let r = raw(200, "Transfer-Encoding: chunked\r\n", body);
            let got = parse_response(&r, 64);
            if ok {
                assert!(got.is_ok(), "body={body:?} err={got:?}");
            } else {
                assert_eq!(got, Err(HttpError::BadChunked), "body={body:?}");
            }
        }
    }

    struct EofReader {
        data: Vec<u8>,
        pos: usize,
        eof: Option<ErrorKind>,
    }

    impl Read for EofReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.pos < self.data.len() {
                let n = (self.data.len() - self.pos).min(out.len()).min(3);
                out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if let Some(kind) = self.eof.take() {
                return Err(std::io::Error::new(kind, "simulated eof"));
            }
            Ok(0)
        }
    }

    fn parse_from_reader(raw: &[u8], eof: Option<ErrorKind>) -> Result<HttpResponse, HttpError> {
        let mut reader = EofReader {
            data: raw.to_vec(),
            pos: 0,
            eof,
        };
        read_and_parse_response(
            &mut reader,
            MAX_HTTP_RESPONSE,
            64 * 1024,
            Instant::now() + std::time::Duration::from_secs(5),
        )
    }

    #[test]
    fn tls_unexpected_eof_without_close_notify_fails_closed() {
        // Close-delimited response: only a clean close_notify ends it.
        let close_delimited = b"HTTP/1.1 200 OK\r\n\r\npartial-close-body".to_vec();
        assert_eq!(
            parse_from_reader(&close_delimited, Some(ErrorKind::UnexpectedEof)),
            Err(HttpError::UnexpectedEof)
        );
        assert_eq!(
            parse_from_reader(&close_delimited, None)
                .unwrap()
                .body
                .as_slice(),
            b"partial-close-body"
        );
        assert_eq!(
            parse_response_with_eof(&close_delimited, 64 * 1024, false),
            Err(HttpError::UnexpectedEof)
        );
        assert!(parse_response_with_eof(&close_delimited, 64 * 1024, true).is_ok());

        // Truncated Content-Length body fails closed on unexpected EOF.
        let truncated_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".to_vec();
        assert_eq!(
            parse_from_reader(&truncated_cl, Some(ErrorKind::UnexpectedEof)),
            Err(HttpError::BadContentLength)
        );
        assert_eq!(
            parse_from_reader(&truncated_cl, None),
            Err(HttpError::BadContentLength)
        );

        // Truncated chunked body (missing terminating zero chunk + CRLF).
        let truncated_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n".to_vec();
        assert_eq!(
            parse_from_reader(&truncated_chunked, Some(ErrorKind::UnexpectedEof)),
            Err(HttpError::BadChunked)
        );
        assert_eq!(
            parse_from_reader(&truncated_chunked, None),
            Err(HttpError::BadChunked)
        );

        // Complete framed bodies succeed even if the peer skipped close_notify.
        let complete_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        assert_eq!(
            parse_from_reader(&complete_cl, Some(ErrorKind::UnexpectedEof))
                .unwrap()
                .body
                .as_slice(),
            b"hello"
        );
        assert_eq!(
            parse_from_reader(&complete_cl, None)
                .unwrap()
                .body
                .as_slice(),
            b"hello"
        );
        let complete_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec();
        assert_eq!(
            parse_from_reader(&complete_chunked, Some(ErrorKind::UnexpectedEof))
                .unwrap()
                .body
                .as_slice(),
            b"hello"
        );
        // Empty response with unclean EOF is a typed transport error.
        assert_eq!(
            parse_from_reader(b"", Some(ErrorKind::UnexpectedEof)),
            Err(HttpError::UnexpectedEof)
        );
    }
}

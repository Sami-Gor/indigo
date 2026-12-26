//! Bounded HTTP/1.x response parsing for indigo-net. Redirects (any 3xx,
//! e.g. 302 to 127.0.0.1 or 169.254.169.254) are REFUSED: the Location header
//! is reported for logging only and is never followed or re-resolved.
#![forbid(unsafe_code)]
use std::fmt;

use zeroize::Zeroizing;

pub const MAX_HTTP_RESPONSE: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    TooLarge(usize),
    NoHeaderTerminator,
    NoStatusLine,
    StatusLineNotUtf8,
    BadStatusLine,
    UnexpectedVersion(String),
    Redirect {
        status: u16,
        location: Option<String>,
    },
    BodyTooLarge {
        len: usize,
        max: usize,
    },
    BadContentLength,
    BadChunked,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::TooLarge(n) => write!(f, "response exceeds 128 KiB cap (len={n})"),
            HttpError::NoHeaderTerminator => write!(f, "no HTTP header terminator"),
            HttpError::NoStatusLine => write!(f, "no HTTP status line"),
            HttpError::StatusLineNotUtf8 => write!(f, "status line not UTF-8"),
            HttpError::BadStatusLine => write!(f, "bad HTTP status line"),
            HttpError::UnexpectedVersion(v) => write!(f, "unexpected HTTP version {v}"),
            HttpError::Redirect { status, location } => match location {
                Some(l) => write!(f, "redirect refused status={status} location={l}"),
                None => write!(f, "redirect refused status={status}"),
            },
            HttpError::BodyTooLarge { len, max } => {
                write!(f, "body length {len} exceeds cap {max}")
            }
            HttpError::BadContentLength => write!(f, "malformed or short Content-Length body"),
            HttpError::BadChunked => write!(f, "malformed chunked response body"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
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

/// Parse a complete raw HTTP/1.x response. `max_body` bounds the decoded body;
/// the raw response is bounded by [`MAX_HTTP_RESPONSE`]. Any 3xx status is a
/// redirect error, never followed.
pub fn parse_response(raw: &[u8], max_body: usize) -> Result<HttpResponse, HttpError> {
    if raw.len() > MAX_HTTP_RESPONSE {
        return Err(HttpError::TooLarge(raw.len()));
    }
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(HttpError::NoHeaderTerminator)?;
    let header_block = &raw[..header_end];
    let line_end = header_block
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(header_block.len());
    let line =
        std::str::from_utf8(&header_block[..line_end]).map_err(|_| HttpError::StatusLineNotUtf8)?;
    let mut parts = line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(HttpError::BadStatusLine)?;
    if !proto.starts_with("HTTP/1.") {
        return Err(HttpError::UnexpectedVersion(proto.to_string()));
    }
    // Collect Location (diagnostics only), Content-Length and chunked
    // transfer-encoding from the headers (case-insensitive).
    let mut location = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    if line_end < header_block.len() {
        for hline in header_block[line_end + 2..].split(|&b| b == b'\n') {
            let hline = hline.strip_suffix(b"\r").unwrap_or(hline);
            let Ok(hs) = std::str::from_utf8(hline) else {
                continue;
            };
            if let Some((name, value)) = hs.split_once(':') {
                let name = name.trim();
                if name.eq_ignore_ascii_case("location") {
                    location = Some(value.trim().to_string());
                } else if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse::<usize>().ok();
                } else if name.eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }
    }
    if (300..400).contains(&status) {
        // Never follow: report the redirect so the caller can fail closed.
        return Err(HttpError::Redirect { status, location });
    }
    let raw_body = &raw[header_end + 4..];
    let decoded: Zeroizing<Vec<u8>> = if chunked {
        decode_chunked(raw_body, max_body)?
    } else if let Some(cl) = content_length {
        if raw_body.len() < cl {
            return Err(HttpError::BadContentLength);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(cl));
        out.extend_from_slice(&raw_body[..cl]);
        out
    } else {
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
        body: decoded,
    })
}

/// Decode a bounded `Transfer-Encoding: chunked` body (strict chunk syntax:
/// hex size, CRLF, data, CRLF; a zero-size chunk ends the body; optional
/// trailers are ignored). Never exceeds `max_body` bytes. The decoded buffer
/// is zeroized on Drop.
pub fn decode_chunked(body: &[u8], max_body: usize) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut pos = 0usize;
    loop {
        let line_end = body[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|i| pos + i)
            .ok_or(HttpError::BadChunked)?;
        let line = std::str::from_utf8(&body[pos..line_end]).map_err(|_| HttpError::BadChunked)?;
        let hex = line.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpError::BadChunked);
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| HttpError::BadChunked)?;
        pos = line_end + 2;
        if size == 0 {
            // Optionally consume trailers until the terminating empty line.
            return Ok(out);
        }
        let Some(end) = pos.checked_add(size) else {
            return Err(HttpError::BadChunked);
        };
        if end > body.len() {
            return Err(HttpError::BadChunked);
        }
        let Some(new_len) = out.len().checked_add(size) else {
            return Err(HttpError::BodyTooLarge {
                len: usize::MAX,
                max: max_body,
            });
        };
        if new_len > max_body {
            return Err(HttpError::BodyTooLarge {
                len: new_len,
                max: max_body,
            });
        }
        out.extend_from_slice(&body[pos..end]);
        pos = end;
        let crlf = pos
            .checked_add(2)
            .and_then(|crlf_end| body.get(pos..crlf_end));
        if crlf != Some(b"\r\n".as_slice()) {
            return Err(HttpError::BadChunked);
        }
        pos += 2;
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
        // Content-Length limits the body even when extra bytes trail the
        // declared length.
        let r = raw(200, "Content-Length: 2\r\n", "{}trailing");
        let got = parse_response(&r, 64).unwrap();
        assert_eq!(got.body.as_slice(), b"{}");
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
        assert!(matches!(
            parse_response(&r, 64),
            Err(HttpError::UnexpectedVersion(_))
        ));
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
}

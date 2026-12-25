//! Checkpoint 2 condition 5: empty/placeholder bearer tokens fail hard.
//!
//! `ruma`'s `SendAccessToken::Always("")` will happily serialize an
//! `Authorization: Bearer ` header (an empty token). Stage 2 Checkpoint 1
//! used that variant only to extract a request *shape* (method, path, JSON
//! body) for `outgoing_requests()`. This module makes the boundary explicit:
//!
//! - `RequestShape` is a shape-only type (method, path, body). It has no
//!   headers and no constructor that accepts a token; the CP1 ruma
//!   `try_into_http_request` call is confined to `Machine::request_shape`
//!   (in `machine.rs`) and returns only `RequestShape`.
//! - `AccessToken` is a validated, zeroizing bearer token. It can only be
//!   constructed from a non-empty, visible-ASCII token bounded to
//!   `MAX_ACCESS_TOKEN_LEN` (no whitespace, CR/LF, control characters, or
//!   non-ASCII bytes). `AccessToken::authorization_header_value()` produces
//!   exactly `Bearer <token>` (bounded by `MAX_TOKEN`).
//! - `AuthorizedRequest` is the real-request wrapper: it requires an
//!   `AccessToken` (or an explicit `Unauthenticated` for allow-listed public
//!   endpoints) and validates the path/method/body caps before any header or
//!   IPC request body is produced. An empty or whitespace token is rejected
//!   with `AuthError` before any `Authorization` header is emitted.
//!
//! No secret is logged: `Debug`/`Display` print lengths or static reasons only.
#![forbid(unsafe_code)]
use std::fmt;

use zeroize::Zeroizing;

use crate::protocol::{
    self, MAX_HTTP_REQUEST_BODY, MAX_PATH, MAX_TOKEN, METHOD_GET, METHOD_POST, METHOD_PUT,
    MSG_HTTP_REQUEST,
};
use crate::secret::SecretString;

/// Maximum raw access-token length so that `Bearer <token>` fits in
/// `MAX_TOKEN` (1024 bytes) on the wire and in the IPC `HTTP_REQUEST` frame.
pub const MAX_ACCESS_TOKEN_LEN: usize = MAX_TOKEN - "Bearer ".len();
/// Hard cap for a full `Authorization` header value (`Bearer <token>`).
pub const MAX_AUTHORIZATION_HEADER_LEN: usize = MAX_TOKEN;

/// Static, non-secret errors. Never contains the token value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    EmptyToken,
    WhitespaceOrControl,
    NonAscii,
    TokenTooLong { len: usize, max: usize },
    SchemeWordNotToken,
    BadMethod(u8),
    Path(&'static str),
    BodyTooLarge { len: usize, max: usize },
    HeaderTooLong { len: usize, max: usize },
    ShapeHasNoAuth,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::EmptyToken => write!(f, "access token is empty"),
            AuthError::WhitespaceOrControl => {
                write!(f, "access token contains whitespace or control characters")
            }
            AuthError::NonAscii => write!(f, "access token contains non-ASCII bytes"),
            AuthError::TokenTooLong { len, max } => {
                write!(f, "access token length {len} exceeds max {max}")
            }
            AuthError::SchemeWordNotToken => write!(f, "access token is the bare 'Bearer' scheme word"),
            AuthError::BadMethod(m) => write!(f, "unsupported HTTP method code {m}"),
            AuthError::Path(r) => write!(f, "invalid request path: {r}"),
            AuthError::BodyTooLarge { len, max } => {
                write!(f, "request body length {len} exceeds cap {max}")
            }
            AuthError::HeaderTooLong { len, max } => {
                write!(f, "authorization header length {len} exceeds cap {max}")
            }
            AuthError::ShapeHasNoAuth => write!(f, "request shape carries no authorization"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Validated bearer access token. Zeroized on Drop (via `SecretString`).
/// Not `Clone` by design; `Debug`/`Display` never print the token.
pub struct AccessToken(SecretString);

impl AccessToken {
    /// Validate and wrap a raw access token. Rejects empty tokens, any
    /// whitespace (space, tab, CR, LF), any control character (0x00-0x1F,
    /// 0x7F), any non-ASCII byte, the bare scheme word `Bearer`, and tokens
    /// longer than `MAX_ACCESS_TOKEN_LEN` (1017; the full `Bearer <token>`
    /// header stays within `MAX_TOKEN` = 1024).
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        if raw.is_empty() {
            return Err(AuthError::EmptyToken);
        }
        let bytes = raw.as_bytes();
        if bytes.len() > MAX_ACCESS_TOKEN_LEN {
            return Err(AuthError::TokenTooLong { len: bytes.len(), max: MAX_ACCESS_TOKEN_LEN });
        }
        for &b in bytes {
            if b < 0x20 || b == 0x7f {
                return Err(AuthError::WhitespaceOrControl);
            }
            if b == b' ' {
                return Err(AuthError::WhitespaceOrControl);
            }
            if b > 0x7e {
                return Err(AuthError::NonAscii);
            }
        }
        if raw.eq_ignore_ascii_case("bearer") {
            return Err(AuthError::SchemeWordNotToken);
        }
        let s = SecretString::new(raw, MAX_ACCESS_TOKEN_LEN).map_err(|_| {
            AuthError::TokenTooLong { len: raw.len(), max: MAX_ACCESS_TOKEN_LEN }
        })?;
        Ok(AccessToken(s))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The full `Authorization` header value: `Bearer <token>`.
    pub fn authorization_header_value(&self) -> Result<SecretString, AuthError> {
        // Temporary copy of the bearer header is extra zeroizing memory; the
        // returned `SecretString` owns the caller-visible copy.
        let mut v = Zeroizing::new(String::with_capacity("Bearer ".len() + self.0.len()));
        v.push_str("Bearer ");
        v.push_str(self.0.as_str());
        if v.len() > MAX_AUTHORIZATION_HEADER_LEN {
            return Err(AuthError::HeaderTooLong {
                len: v.len(),
                max: MAX_AUTHORIZATION_HEADER_LEN,
            });
        }
        SecretString::new(v.as_str(), MAX_AUTHORIZATION_HEADER_LEN)
            .map_err(|_| AuthError::HeaderTooLong { len: v.len(), max: MAX_AUTHORIZATION_HEADER_LEN })
    }

    /// Raw token bytes for the encrypted session record only. Never log.
    pub fn expose_for_session(&self) -> &str {
        self.0.as_str()
    }

    /// Explicit wipe (also happens on Drop).
    pub fn wipe_and_check(&mut self) -> bool {
        self.0.wipe_and_check()
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken").field("len", &self.0.len()).finish()
    }
}

impl fmt::Display for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted token len={}>", self.0.len())
    }
}

/// Shape-only request: method code, path and JSON body. Deliberately carries
/// no headers and no authorization, so a CP1 shape-extraction path can never
/// turn into a real request.
pub struct RequestShape {
    pub method: u8,
    pub path: String,
    body: SecretString,
}

impl RequestShape {
    pub fn new(method: u8, path: String, body: Vec<u8>) -> Result<Self, AuthError> {
        validate_method(method)?;
        validate_path(&path)?;
        if body.len() > MAX_HTTP_REQUEST_BODY {
            return Err(AuthError::BodyTooLarge { len: body.len(), max: MAX_HTTP_REQUEST_BODY });
        }
        // Body JSON is held in a zeroizing SecretString-compatible buffer:
        // use SecretString over the UTF-8 JSON text (all ruma bodies are JSON).
        let text = String::from_utf8(body).map_err(|_| AuthError::Path("body is not UTF-8 JSON"))?;
        let secret = SecretString::new(&text, MAX_HTTP_REQUEST_BODY)
            .map_err(|_| AuthError::BodyTooLarge { len: text.len(), max: MAX_HTTP_REQUEST_BODY })?;
        Ok(RequestShape { method, path, body: secret })
    }

    pub fn body_bytes(&self) -> &[u8] {
        self.body.as_str().as_bytes()
    }

    pub fn body_len(&self) -> usize {
        self.body.len()
    }

    /// No header ever exists on a shape.
    pub fn authorization_header(&self) -> Result<(), AuthError> {
        Err(AuthError::ShapeHasNoAuth)
    }
}

impl fmt::Debug for RequestShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestShape")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("body_len", &self.body.len())
            .field("auth", &"none")
            .finish()
    }
}

fn validate_method(method: u8) -> Result<(), AuthError> {
    match method {
        METHOD_GET | METHOD_POST | METHOD_PUT => Ok(()),
        other => Err(AuthError::BadMethod(other)),
    }
}

fn validate_path(path: &str) -> Result<(), AuthError> {
    if path.is_empty() || path.len() > MAX_PATH {
        return Err(AuthError::Path("length"));
    }
    if !path.starts_with('/') {
        return Err(AuthError::Path("not absolute"));
    }
    if !path.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(AuthError::Path("syntax"));
    }
    Ok(())
}

/// Authorization for a real request: either a validated `AccessToken`
/// (`Bearer <token>`) or an explicit `Unauthenticated` marker for the few
/// allow-listed public endpoints (e.g. `GET /_matrix/client/versions`).
pub enum RequestAuth<'a> {
    Bearer(&'a AccessToken),
    Unauthenticated,
}

/// A real, wire-bound request: validated method, path, body and an
/// authorization state that can only be a validated token or an explicit
/// unauthenticated request. Producing the IPC `HTTP_REQUEST` body or the
/// `Authorization` header requires going through this type; an empty or
/// whitespace token can never construct one.
pub struct AuthorizedRequest {
    method: u8,
    path: String,
    auth_header: Option<SecretString>,
    body: Zeroizing<Vec<u8>>,
}

impl AuthorizedRequest {
    pub fn build(
        method: u8,
        path: String,
        auth: RequestAuth<'_>,
        body: Vec<u8>,
    ) -> Result<Self, AuthError> {
        validate_method(method)?;
        validate_path(&path)?;
        if body.len() > MAX_HTTP_REQUEST_BODY {
            return Err(AuthError::BodyTooLarge { len: body.len(), max: MAX_HTTP_REQUEST_BODY });
        }
        let auth_header = match auth {
            RequestAuth::Bearer(token) => Some(token.authorization_header_value()?),
            RequestAuth::Unauthenticated => None,
        };
        Ok(AuthorizedRequest { method, path, auth_header, body: Zeroizing::new(body) })
    }

    pub fn method(&self) -> u8 {
        self.method
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The `Authorization` header value if this request is authenticated.
    /// Only a validated `Bearer <non-empty token>` can ever be returned.
    pub fn authorization_header_value(&self) -> Option<&SecretString> {
        self.auth_header.as_ref()
    }

    /// Render the HTTP `Authorization` header line (without CRLF) for a real
    /// wire request. `None` when the request is explicitly unauthenticated.
    pub fn authorization_header_line(&self) -> Option<Zeroizing<String>> {
        self.auth_header
            .as_ref()
            .map(|h| Zeroizing::new(format!("Authorization: {}", h.as_str())))
    }

    /// Encode the bounded IPC v2 `HTTP_REQUEST` body (method, auth grant,
    /// path, body). For unauthenticated requests the grant length is zero.
    /// The returned buffer is zeroized on Drop.
    pub fn to_ipc_http_request_body(&self) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let grant: &[u8] = match &self.auth_header {
            Some(h) => h.as_str().as_bytes(),
            None => &[],
        };
        protocol::encode_http_request_body(self.method, &self.path, grant, &self.body)
            .map(Zeroizing::new)
            .map_err(|_| AuthError::Path("ipc encode rejected request"))
    }
}

impl fmt::Debug for AuthorizedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("authenticated", &self.auth_header.is_some())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Message type sanity check used by tests: the IPC body is a v2
/// `HTTP_REQUEST`.
pub fn ipc_message_type_for_request() -> u8 {
    MSG_HTTP_REQUEST
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruma::api::auth_scheme::SendAccessToken;
    use ruma::api::client::keys::upload_keys;
    use ruma::api::{MatrixVersion, OutgoingRequestExt, SupportedVersions};
    use std::collections::BTreeSet;
    use zeroize::Zeroize;

    const VALID: &str = "syt_cp2_valid_token_9f3a";

    #[test]
    fn rejects_empty_whitespace_control_and_oversize_tokens() {
        for bad in [
            "",
            " ",
            "   ",
            "\t",
            "\r",
            "\n",
            "\r\n",
            "tok en",
            "Bear er",
            "Bearer",
            "bearer",
            "tok\r\nX-Injected: 1",
            "tok\nX-Injected: 1",
            "tok\0rest",
            "tok\x1frest",
            "tok\x7frest",
            "tök",
        ] {
            assert!(AccessToken::parse(bad).is_err(), "must reject token {bad:?}");
        }
        // Length bound: 1017 accepted, 1018 rejected (header stays <= 1024).
        let max_ok = "a".repeat(MAX_ACCESS_TOKEN_LEN);
        let tok = AccessToken::parse(&max_ok).unwrap();
        let header = tok.authorization_header_value().unwrap();
        assert_eq!(header.len(), MAX_TOKEN);
        assert!(header.as_str().starts_with("Bearer "));
        let too_long = "a".repeat(MAX_ACCESS_TOKEN_LEN + 1);
        assert_eq!(
            AccessToken::parse(&too_long).unwrap_err(),
            AuthError::TokenTooLong { len: MAX_ACCESS_TOKEN_LEN + 1, max: MAX_ACCESS_TOKEN_LEN }
        );
        // Valid token: exact header, hidden from Debug/Display.
        let mut tok = AccessToken::parse(VALID).unwrap();
        let header = tok.authorization_header_value().unwrap();
        assert_eq!(header.as_str(), format!("Bearer {VALID}"));
        let shown = format!("{tok:?} {tok} {header:?} {header}");
        assert!(!shown.contains(VALID));
        assert!(shown.contains("redacted"));
        assert!(tok.wipe_and_check());
    }

    #[test]
    fn authorized_request_rejects_empty_bearer_before_any_header() {
        // Empty/whitespace tokens cannot even become an AccessToken, so no
        // AuthorizedRequest or Authorization header can be produced from them.
        assert_eq!(AccessToken::parse("").unwrap_err(), AuthError::EmptyToken);
        assert_eq!(AccessToken::parse("   ").unwrap_err(), AuthError::WhitespaceOrControl);
        assert_eq!(AccessToken::parse("\r\n").unwrap_err(), AuthError::WhitespaceOrControl);
        assert_eq!(AccessToken::parse("tok\r\nX: 1").unwrap_err(), AuthError::WhitespaceOrControl);

        let tok = AccessToken::parse(VALID).unwrap();
        let req = AuthorizedRequest::build(
            METHOD_POST,
            "/_matrix/client/v3/keys/upload".to_string(),
            RequestAuth::Bearer(&tok),
            b"{}".to_vec(),
        )
        .unwrap();
        let line = req.authorization_header_line().unwrap();
        assert_eq!(line.as_str(), format!("Authorization: Bearer {VALID}"));
        assert!(!line.contains("\r"));
        assert!(!line.contains("\n"));
        assert_ne!(line.as_str(), "Authorization: Bearer ");
        let dbg = format!("{req:?}");
        assert!(!dbg.contains(VALID));
        assert!(dbg.contains("authenticated: true"));
        let body = req.to_ipc_http_request_body().unwrap();
        assert_eq!(body[0], METHOD_POST);
        let auth_len = u16::from_be_bytes([body[1], body[2]]) as usize;
        let path_len = u16::from_be_bytes([body[3], body[4]]) as usize;
        let grant = &body[5 + path_len..5 + path_len + auth_len];
        assert_eq!(grant, format!("Bearer {VALID}").as_bytes());
        protocol::validate_message(MSG_HTTP_REQUEST, &body).unwrap();

        // Explicit unauthenticated request never emits an Authorization header.
        let unauth = AuthorizedRequest::build(
            METHOD_GET,
            "/_matrix/client/versions".to_string(),
            RequestAuth::Unauthenticated,
            Vec::new(),
        )
        .unwrap();
        assert!(unauth.authorization_header_value().is_none());
        assert!(unauth.authorization_header_line().is_none());
        let ipc = unauth.to_ipc_http_request_body().unwrap();
        assert_eq!(u16::from_be_bytes([ipc[1], ipc[2]]), 0);
        protocol::validate_message(MSG_HTTP_REQUEST, &ipc).unwrap();
    }

    #[test]
    fn shape_has_no_headers_and_cannot_leak_auth() {
        let shape = RequestShape::new(METHOD_POST, "/_matrix/client/v3/keys/upload".to_string(), b"{}".to_vec())
            .unwrap();
        assert_eq!(shape.authorization_header(), Err(AuthError::ShapeHasNoAuth));
        let dbg = format!("{shape:?}");
        assert!(dbg.contains("auth: \"none\""));
        assert!(!dbg.to_lowercase().contains("authorization:"));
    }

    #[test]
    fn ruma_send_access_token_always_empty_is_not_a_real_authorization() {
        // Build a real ruma KeysUpload request (this endpoint requires an
        // access token in its metadata).
        let req = upload_keys::v3::Request::new();
        // ruma with SendAccessToken::Always("") does NOT reject the empty
        // token: it serializes an invalid `Authorization: Bearer ` header.
        // That is exactly why the shape helper must discard headers and the
        // real path must never use Always("").
        let versions = || std::borrow::Cow::Owned(SupportedVersions {
            versions: BTreeSet::from([MatrixVersion::V1_19]),
            features: BTreeSet::new(),
        });
        let http = req
            .try_into_http_request::<Vec<u8>>("https://indigo.invalid", SendAccessToken::Always(""), versions())
            .expect("ruma serializes Always(\"\") (this is the hazard)");
        match http.headers().get("authorization") {
            Some(h) => {
                let v = h.to_str().unwrap_or("");
                assert_eq!(v, "Bearer ", "ruma emitted an empty bearer placeholder");
                assert!(!v.starts_with("Bearer ") || v.trim() == "Bearer");
            }
            None => {
                // If a future ruma version rejects it, that is also safe.
            }
        }
        // Meanwhile our wrapper rejects an empty bearer token hard.
        assert!(AccessToken::parse("").is_err());
        // And no AuthorizedRequest built from a valid token ever produces an
        // empty Authorization header.
        let tok = AccessToken::parse(VALID).unwrap();
        let real = AuthorizedRequest::build(
            METHOD_POST,
            "/_matrix/client/v3/keys/upload".to_string(),
            RequestAuth::Bearer(&tok),
            b"{}".to_vec(),
        )
        .unwrap();
        let line = real.authorization_header_line().unwrap();
        assert!(line.starts_with("Authorization: Bearer "));
        assert!(line.len() > "Authorization: Bearer ".len());
        assert!(!line.ends_with(' '));
    }

    #[test]
    fn request_buffers_zeroize_and_wipe_on_explicit_zeroize() {
        let tok = AccessToken::parse(VALID).unwrap();
        let body_secret = br#"{"password":"pw-canary-m1"}"#.to_vec();
        let mut req = AuthorizedRequest::build(
            METHOD_POST,
            "/_matrix/client/v3/login".to_string(),
            RequestAuth::Bearer(&tok),
            body_secret.clone(),
        )
        .unwrap();
        // The stored request body is zeroizing and can be explicitly wiped.
        assert!(req.body.windows(body_secret.len()).any(|w| w == body_secret));
        req.body.zeroize();
        assert!(req.body.iter().all(|&b| b == 0), "request body must wipe");

        // The encoded IPC body is returned in a Zeroizing buffer.
        let mut encoded = req.to_ipc_http_request_body().unwrap();
        assert!(encoded.windows(VALID.len()).any(|w| w == VALID.as_bytes()));
        encoded.zeroize();
        assert!(encoded.iter().all(|&b| b == 0), "encoded request must wipe");

        // The Authorization header line is a Zeroizing String.
        let mut line = req.authorization_header_line().unwrap();
        assert!(line.contains(VALID));
        line.zeroize();
        assert!(line.as_bytes().iter().all(|&b| b == 0), "header line must wipe");

        // The token's own Authorization header value wipes on request/helper.
        let mut header = tok.authorization_header_value().unwrap();
        assert_eq!(header.as_str(), format!("Bearer {VALID}"));
        assert!(header.wipe_and_check());
        assert!(header.is_wiped());
    }
}

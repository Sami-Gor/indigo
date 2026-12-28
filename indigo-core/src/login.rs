//! Checkpoint 3 login / session-restore helpers for indigo-core.
//!
//! - `TestConfig`: the throwaway test-homeserver configuration written by
//!   `cargo xtask homeserver test-config` (`/etc/indigo/test-config.json`
//!   in the QEMU image, injected via `VIOLET_INITFS_EXTRA`). Only the
//!   `test-homeserver` build reads it; parsing and validation are always
//!   compiled so they can be unit-tested, but release builds never touch the
//!   file.
//! - `build_login_body`: builds the bounded `POST /_matrix/client/v3/login`
//!   JSON for `m.login.password`. The password is copied into a zeroizing
//!   buffer; `Debug`/`Display` of every type here never prints secrets.
//! - `parse_login_response`: parses ONLY `user_id`, `device_id` and
//!   `access_token` from the login response (extra fields ignored, an
//!   `errcode` fails closed) and wipes the raw response buffer immediately.
//! - `parse_whoami_response`: parses `user_id` and optional `device_id` from
//!   `GET /_matrix/client/v3/account/whoami` and wipes the raw buffer.
//!
//! No code path in this module accepts or targets `matrix.org`; hosts under
//! `matrix.org` are rejected by [`host_is_forbidden`].
#![forbid(unsafe_code)]
use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::auth::AccessToken;
use crate::secret::{SecretBuffer, SecretString};

/// Guest path of the injected throwaway test config (never in release).
pub const TEST_CONFIG_PATH: &str = "/etc/indigo/test-config.json";
/// Exact allow-listed login endpoint (must match indigo-net's allow-list).
pub const LOGIN_PATH: &str = "/_matrix/client/v3/login";
/// Exact allow-listed whoami endpoint (must match indigo-net's allow-list).
pub const WHOAMI_PATH: &str = "/_matrix/client/v3/account/whoami";
/// Hard cap for the test config file read.
pub const MAX_TEST_CONFIG_BYTES: usize = 16 * 1024;
/// Maximum username / password / passphrase lengths accepted from config.
pub const MAX_CREDENTIAL_LEN: usize = 256;
/// Hosts that must never be contacted from CP3 code paths.
pub const FORBIDDEN_HOST: &str = "matrix.org";

/// Static, non-secret login/restore errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    Io,
    TooLarge,
    BadConfig,
    MissingField,
    ForbiddenHost,
    BadCredential,
    BadBody,
    MatrixError,
    MissingAccessToken,
    BadToken,
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            LoginError::Io => "config io error",
            LoginError::TooLarge => "config too large",
            LoginError::BadConfig => "invalid test config",
            LoginError::MissingField => "missing required field",
            LoginError::ForbiddenHost => "forbidden homeserver host",
            LoginError::BadCredential => "invalid credential text",
            LoginError::BadBody => "malformed response body",
            LoginError::MatrixError => "homeserver returned an error",
            LoginError::MissingAccessToken => "response has no access token",
            LoginError::BadToken => "invalid access token",
        };
        f.write_str(s)
    }
}

impl std::error::Error for LoginError {}

/// True when `host` is `matrix.org` or a subdomain of it (case-insensitive),
/// or is a loopback/localhost name that must never be a guest target.
pub fn host_is_forbidden(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if h == FORBIDDEN_HOST || h.ends_with(&format!(".{FORBIDDEN_HOST}")) {
        return true;
    }
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    // Numeric IPv4 literals are refused as homeserver hostnames.
    if h.split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    false
}

/// Validate a homeserver hostname (non-empty, <=255, hostname syntax, not a
/// forbidden host). Returns the original string slice on success.
pub fn validate_homeserver(host: &str) -> Result<&str, LoginError> {
    if host.is_empty() || host.len() > 255 {
        return Err(LoginError::BadConfig);
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(LoginError::BadConfig);
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(LoginError::BadConfig);
    }
    if host_is_forbidden(host) {
        return Err(LoginError::ForbiddenHost);
    }
    Ok(host)
}

fn valid_credential(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_CREDENTIAL_LEN && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Throwaway test-homeserver configuration. `password` and
/// `unlock_passphrase` are zeroized on Drop; `Debug` redacts them.
pub struct TestConfig {
    pub hostname: String,
    pub username: String,
    password: String,
    unlock_passphrase: String,
    pub room_id: String,
    pub canary_message: String,
    pub ca_cert: String,
}

impl TestConfig {
    /// Password for the throwaway account (never log).
    pub fn password(&self) -> &str {
        &self.password
    }

    /// Unlock passphrase for the encrypted store/session (never log).
    pub fn unlock_passphrase(&self) -> &str {
        &self.unlock_passphrase
    }

    /// Copy the password into a zeroizing secret string.
    pub fn password_secret(&self) -> Result<SecretString, LoginError> {
        SecretString::new(&self.password, MAX_CREDENTIAL_LEN).map_err(|_| LoginError::BadCredential)
    }

    /// Copy the unlock passphrase into a zeroizing secret string.
    pub fn unlock_secret(&self) -> Result<SecretString, LoginError> {
        SecretString::new(&self.unlock_passphrase, MAX_CREDENTIAL_LEN)
            .map_err(|_| LoginError::BadCredential)
    }
}

impl fmt::Debug for TestConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestConfig")
            .field("hostname", &self.hostname)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("unlock_passphrase", &"<redacted>")
            .field("room_id", &self.room_id)
            .field("canary_message", &"<redacted>")
            .field("ca_cert", &self.ca_cert)
            .finish()
    }
}

impl Drop for TestConfig {
    fn drop(&mut self) {
        self.password.zeroize();
        self.unlock_passphrase.zeroize();
    }
}

#[derive(Deserialize)]
struct RawTestConfig {
    hostname: String,
    username: String,
    password: String,
    unlock_passphrase: String,
    room_id: String,
    canary_message: String,
    ca_cert: String,
}

/// Parse a test-config JSON document. The buffer is wiped after parsing.
pub fn parse_test_config(bytes: &mut Vec<u8>) -> Result<TestConfig, LoginError> {
    if bytes.is_empty() || bytes.len() > MAX_TEST_CONFIG_BYTES {
        bytes.zeroize();
        return Err(LoginError::TooLarge);
    }
    let parsed: Result<RawTestConfig, _> = serde_json::from_slice(bytes);
    bytes.zeroize();
    let mut raw = parsed.map_err(|_| LoginError::BadConfig)?;
    if let Err(e) = validate_homeserver(&raw.hostname) {
        wipe_raw_test_config(&mut raw);
        return Err(e);
    }
    if !valid_credential(&raw.username)
        || raw.password.is_empty()
        || raw.password.len() > MAX_CREDENTIAL_LEN
        || raw.unlock_passphrase.is_empty()
        || raw.unlock_passphrase.len() > MAX_CREDENTIAL_LEN
        || raw.room_id.is_empty()
        || raw.room_id.len() > 255
        || raw.ca_cert.is_empty()
        || raw.ca_cert.len() > 255
        || raw.canary_message.len() > 4096
    {
        wipe_raw_test_config(&mut raw);
        return Err(LoginError::BadCredential);
    }
    Ok(TestConfig {
        hostname: raw.hostname,
        username: raw.username,
        password: raw.password,
        unlock_passphrase: raw.unlock_passphrase,
        room_id: raw.room_id,
        canary_message: raw.canary_message,
        ca_cert: raw.ca_cert,
    })
}

/// Zeroize the secret fields of a parsed raw test config on validation error.
fn wipe_raw_test_config(raw: &mut RawTestConfig) {
    raw.password.zeroize();
    raw.unlock_passphrase.zeroize();
}

/// Read the test config from `path` (bounded), wiping the raw file buffer.
/// Callers must only invoke this under the test-homeserver feature.
pub fn read_test_config(path: &Path) -> Result<TestConfig, LoginError> {
    let meta = fs::metadata(path).map_err(|_| LoginError::Io)?;
    if meta.len() as usize > MAX_TEST_CONFIG_BYTES {
        return Err(LoginError::TooLarge);
    }
    let mut bytes = fs::read(path).map_err(|_| LoginError::Io)?;
    parse_test_config(&mut bytes)
}

#[derive(Serialize)]
struct LoginIdentifier<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    user: &'a str,
}

#[derive(Serialize)]
struct LoginBody<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    identifier: LoginIdentifier<'a>,
    password: &'a str,
    initial_device_display_name: &'a str,
}

/// Build the bounded `m.login.password` JSON body. The returned
/// `SecretBuffer` contains the password and is wiped on drop.
pub fn build_login_body(
    username: &str,
    password: &SecretString,
) -> Result<SecretBuffer, LoginError> {
    if username.is_empty()
        || username.len() > MAX_CREDENTIAL_LEN
        || !username.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(LoginError::BadCredential);
    }
    let body = LoginBody {
        kind: "m.login.password",
        identifier: LoginIdentifier {
            kind: "m.id.user",
            user: username,
        },
        password: password.as_str(),
        initial_device_display_name: "indigo-cp3",
    };
    let bytes = serde_json::to_vec(&body).map_err(|_| LoginError::BadBody)?;
    SecretBuffer::from_vec(bytes, crate::protocol::MAX_HTTP_REQUEST_BODY)
        .map_err(|_| LoginError::TooLarge)
}

#[derive(Deserialize)]
struct RawLoginResponse {
    user_id: Option<String>,
    device_id: Option<String>,
    access_token: Option<String>,
    errcode: Option<String>,
}

/// Successful login outcome: identity + validated access token. `Debug`
/// never prints the token.
pub struct LoginOk {
    pub user_id: String,
    pub device_id: String,
    pub access_token: AccessToken,
}

impl fmt::Debug for LoginOk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginOk")
            .field("user_id_present", &!self.user_id.is_empty())
            .field("device_id_present", &!self.device_id.is_empty())
            .field("access_token_len", &self.access_token.len())
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// Parse a login response, extracting ONLY `user_id`, `device_id` and
/// `access_token`. The raw response buffer is zeroized on every path.
pub fn parse_login_response(body: &mut Vec<u8>) -> Result<LoginOk, LoginError> {
    let parsed: Result<RawLoginResponse, _> = serde_json::from_slice(body);
    body.zeroize();
    let mut raw = parsed.map_err(|_| LoginError::BadBody)?;
    if raw.errcode.is_some() {
        wipe_login_raw(&mut raw);
        return Err(LoginError::MatrixError);
    }
    let user_id = raw.user_id.take().unwrap_or_default();
    let device_id = raw.device_id.take().unwrap_or_default();
    let mut token_str = raw.access_token.take().unwrap_or_default();
    if user_id.is_empty() || device_id.is_empty() {
        token_str.zeroize();
        return Err(LoginError::MissingField);
    }
    if token_str.is_empty() {
        return Err(LoginError::MissingAccessToken);
    }
    let token = match AccessToken::parse(&token_str) {
        Ok(t) => t,
        Err(_) => {
            token_str.zeroize();
            return Err(LoginError::BadToken);
        }
    };
    token_str.zeroize();
    Ok(LoginOk {
        user_id,
        device_id,
        access_token: token,
    })
}

fn wipe_login_raw(raw: &mut RawLoginResponse) {
    if let Some(s) = raw.access_token.as_mut() {
        s.zeroize();
    }
}

#[derive(Deserialize)]
struct RawWhoamiResponse {
    user_id: Option<String>,
    device_id: Option<String>,
    errcode: Option<String>,
}

/// Parsed `whoami` response (never contains the token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhoamiOk {
    pub user_id: String,
    pub device_id: Option<String>,
}

/// Parse `GET /_matrix/client/v3/account/whoami`, wiping the raw buffer.
pub fn parse_whoami_response(body: &mut Vec<u8>) -> Result<WhoamiOk, LoginError> {
    let parsed: Result<RawWhoamiResponse, _> = serde_json::from_slice(body);
    body.zeroize();
    let raw = parsed.map_err(|_| LoginError::BadBody)?;
    if raw.errcode.is_some() {
        return Err(LoginError::MatrixError);
    }
    let user_id = raw.user_id.unwrap_or_default();
    if user_id.is_empty() {
        return Err(LoginError::MissingField);
    }
    Ok(WhoamiOk {
        user_id,
        device_id: raw.device_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG_JSON: &str = r#"{
        "hostname": "indigo-hs.test",
        "username": "throwaway-user",
        "password": "pw-secret-value-XYZ",
        "unlock_passphrase": "unlock-secret-value-ABC",
        "room_id": "!room:indigo-hs.test",
        "canary_message": "CANARY-BODY-DO-NOT-LOG",
        "ca_cert": "/etc/ssl/certs/ca-certificates.crt"
    }"#;

    #[test]
    fn test_config_parse_redacts_and_wipes() {
        let mut bytes = CONFIG_JSON.as_bytes().to_vec();
        let cfg = parse_test_config(&mut bytes).unwrap();
        assert!(bytes.iter().all(|&b| b == 0), "config buffer must be wiped");
        assert_eq!(cfg.hostname, "indigo-hs.test");
        assert_eq!(cfg.username, "throwaway-user");
        assert_eq!(cfg.password(), "pw-secret-value-XYZ");
        assert_eq!(cfg.unlock_passphrase(), "unlock-secret-value-ABC");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("pw-secret-value-XYZ"));
        assert!(!dbg.contains("unlock-secret-value-ABC"));
        assert!(!dbg.contains("CANARY-BODY-DO-NOT-LOG"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn test_config_rejects_forbidden_hosts_and_bad_input() {
        for host in [
            "matrix.org",
            "sub.matrix.org",
            "MATRIX.ORG",
            "localhost",
            "127.0.0.1",
        ] {
            let mut bytes = CONFIG_JSON.replace("indigo-hs.test", host).into_bytes();
            let err = parse_test_config(&mut bytes).unwrap_err();
            assert!(
                matches!(err, LoginError::ForbiddenHost | LoginError::BadConfig),
                "host {host} must be rejected, got {err:?}"
            );
        }
        let mut bytes = b"not json".to_vec();
        assert_eq!(
            parse_test_config(&mut bytes).unwrap_err(),
            LoginError::BadConfig
        );
        assert!(bytes.iter().all(|&b| b == 0));
        // Oversize input is refused and wiped.
        let mut big = vec![b'a'; MAX_TEST_CONFIG_BYTES + 1];
        assert_eq!(
            parse_test_config(&mut big).unwrap_err(),
            LoginError::TooLarge
        );
        assert!(big.iter().all(|&b| b == 0));
    }

    #[test]
    fn raw_test_config_wipe_helper_zeroizes_secrets() {
        let mut raw = RawTestConfig {
            hostname: "indigo-hs.test".to_string(),
            username: "throwaway-user".to_string(),
            password: "pw-secret-value-XYZ".to_string(),
            unlock_passphrase: "unlock-secret-value-ABC".to_string(),
            room_id: "!room:indigo-hs.test".to_string(),
            canary_message: "CANARY-BODY-DO-NOT-LOG".to_string(),
            ca_cert: "/etc/ssl/certs/ca-certificates.crt".to_string(),
        };
        wipe_raw_test_config(&mut raw);
        assert!(raw.password.bytes().all(|b| b == 0), "password must wipe");
        assert!(
            raw.unlock_passphrase.bytes().all(|b| b == 0),
            "unlock passphrase must wipe"
        );
    }

    #[test]
    fn login_body_contains_only_expected_fields_and_zeroizes() {
        let pass = SecretString::new("pw-secret-value-XYZ", MAX_CREDENTIAL_LEN).unwrap();
        let body = build_login_body("throwaway-user", &pass).unwrap();
        let text = std::str::from_utf8(body.as_slice()).unwrap();
        assert!(text.contains("\"type\":\"m.login.password\""));
        assert!(text.contains("\"type\":\"m.id.user\""));
        assert!(text.contains("\"user\":\"throwaway-user\""));
        assert!(text.contains("\"password\":\"pw-secret-value-XYZ\""));
        let mut body = body;
        assert!(body.wipe_and_check());
    }

    #[test]
    fn login_response_parses_only_three_fields_and_wipes() {
        let mut body = br#"{"user_id":"@u:indigo-hs.test","device_id":"DEV1","access_token":"syt_cp3_token_abcd1234","home_server":"indigo-hs.test","refresh_token":"should-be-ignored","well_known":{"m.homeserver":{"base_url":"https://indigo-hs.test"}}}"#.to_vec();
        let ok = parse_login_response(&mut body).unwrap();
        assert!(
            body.iter().all(|&b| b == 0),
            "response buffer must be wiped"
        );
        assert_eq!(ok.user_id, "@u:indigo-hs.test");
        assert_eq!(ok.device_id, "DEV1");
        assert_eq!(
            ok.access_token.expose_for_session(),
            "syt_cp3_token_abcd1234"
        );
        let dbg = format!("{ok:?}");
        assert!(!dbg.contains("syt_cp3_token_abcd1234"));
        assert!(dbg.contains("redacted"));
    }

    #[test]
    fn login_response_rejects_errors_and_missing_fields() {
        let mut err = br#"{"errcode":"M_FORBIDDEN","error":"nope"}"#.to_vec();
        assert_eq!(
            parse_login_response(&mut err).unwrap_err(),
            LoginError::MatrixError
        );
        assert!(err.iter().all(|&b| b == 0));
        let mut missing = br#"{"user_id":"@u:indigo-hs.test","device_id":"D"}"#.to_vec();
        assert_eq!(
            parse_login_response(&mut missing).unwrap_err(),
            LoginError::MissingAccessToken
        );
        let mut badtoken =
            br#"{"user_id":"@u:indigo-hs.test","device_id":"D","access_token":"Bearer x y"}"#
                .to_vec();
        assert_eq!(
            parse_login_response(&mut badtoken).unwrap_err(),
            LoginError::BadToken
        );
        let mut garbage = b"<>{}".to_vec();
        assert_eq!(
            parse_login_response(&mut garbage).unwrap_err(),
            LoginError::BadBody
        );
        assert!(garbage.iter().all(|&b| b == 0));
    }

    #[test]
    fn whoami_response_parses_and_wipes() {
        let mut body =
            br#"{"user_id":"@u:indigo-hs.test","device_id":"DEV1","is_guest":false}"#.to_vec();
        let who = parse_whoami_response(&mut body).unwrap();
        assert!(body.iter().all(|&b| b == 0));
        assert_eq!(who.user_id, "@u:indigo-hs.test");
        assert_eq!(who.device_id.as_deref(), Some("DEV1"));
        let mut err = br#"{"errcode":"M_UNKNOWN_TOKEN"}"#.to_vec();
        assert_eq!(
            parse_whoami_response(&mut err).unwrap_err(),
            LoginError::MatrixError
        );
    }

    #[test]
    fn cp3_paths_never_target_matrix_org() {
        assert!(!LOGIN_PATH.contains(FORBIDDEN_HOST));
        assert!(!WHOAMI_PATH.contains(FORBIDDEN_HOST));
        assert!(host_is_forbidden("matrix.org"));
        assert!(host_is_forbidden("a.matrix.org"));
        assert!(!host_is_forbidden("indigo-hs.test"));
        assert_eq!(
            validate_homeserver("indigo-hs.test").unwrap(),
            "indigo-hs.test"
        );
        assert_eq!(
            validate_homeserver("matrix.org").unwrap_err(),
            LoginError::ForbiddenHost
        );
    }
}

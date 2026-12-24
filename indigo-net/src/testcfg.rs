//! Checkpoint 3 homeserver configuration for indigo-net.
//!
//! Default/release builds use a compile-time pinned homeserver host and only
//! the embedded `webpki-roots`. The test-only `test-homeserver` feature (off
//! by default, enabled only by the Stage 2 CP3 QEMU build script) reads the
//! throwaway `/etc/indigo/test-config.json` (injected via VIOLET_INITFS_EXTRA)
//! for the homeserver hostname and the CA bundle path, and trusts that CA
//! alongside the embedded roots.
//!
//! `matrix.org` (and subdomains), `localhost` and numeric IPv4 literals are
//! always rejected as CP3 homeserver hosts in this module.
#![forbid(unsafe_code)]
use std::fmt;
use std::fs;
use std::path::Path;

use zeroize::Zeroize;

/// Guest path of the injected throwaway test config (never read in release).
pub const TEST_CONFIG_PATH: &str = "/etc/indigo/test-config.json";
/// Hard cap for the config file read.
pub const MAX_TEST_CONFIG_BYTES: usize = 16 * 1024;
/// Compile-time pinned homeserver for non-test builds (never matrix.org).
pub const PINNED_HOMESERVER: &str = "indigo.invalid";
/// Default guest CA bundle path (populated by `VIOLET_SSL_CERTS`).
pub const DEFAULT_CA_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Hosts that must never be contacted from CP3 code paths.
pub const FORBIDDEN_HOST: &str = "matrix.org";
/// Cap for the parsed CA bundle (PEM).
pub const MAX_CA_BUNDLE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    Io,
    TooLarge,
    BadJson,
    MissingField,
    BadHost,
    BadPem,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ConfigError::Io => "config io error",
            ConfigError::TooLarge => "config too large",
            ConfigError::BadJson => "config is not valid JSON",
            ConfigError::MissingField => "config missing a required field",
            ConfigError::BadHost => "invalid or forbidden homeserver hostname",
            ConfigError::BadPem => "invalid CA certificate PEM",
        };
        f.write_str(s)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeserverConfig {
    pub hostname: String,
    /// Guest path of a CA bundle to trust in addition to webpki-roots (only
    /// ever set under `test-homeserver`).
    pub ca_cert: Option<String>,
    /// Throwaway test room id from the test config (used only by the
    /// `e2e-proof` bounded room-send allow-list; never logged).
    pub room_id: Option<String>,
}

/// True when `host` is `matrix.org` / a subdomain, a localhost name, or a
/// numeric IPv4 literal (never a valid CP3 homeserver hostname).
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
    if h.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())) {
        return true;
    }
    false
}

/// Validate a homeserver hostname (<=255, hostname charset, not forbidden).
pub fn validate_host(host: &str) -> Result<(), ConfigError> {
    if host.is_empty() || host.len() > 255 {
        return Err(ConfigError::BadHost);
    }
    if !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Err(ConfigError::BadHost);
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(ConfigError::BadHost);
    }
    if host_is_forbidden(host) {
        return Err(ConfigError::BadHost);
    }
    Ok(())
}

/// Parse the `hostname` and `ca_cert` fields from a test-config JSON document.
/// The raw buffer is wiped after parsing.
pub fn parse_config_json(bytes: &mut Vec<u8>) -> Result<HomeserverConfig, ConfigError> {
    if bytes.is_empty() || bytes.len() > MAX_TEST_CONFIG_BYTES {
        bytes.zeroize();
        return Err(ConfigError::TooLarge);
    }
    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(bytes);
    bytes.zeroize();
    let value = parsed.map_err(|_| ConfigError::BadJson)?;
    let hostname = value
        .get("hostname")
        .and_then(|v| v.as_str())
        .ok_or(ConfigError::MissingField)?
        .to_string();
    validate_host(&hostname)?;
    let ca_cert = match value.get("ca_cert").and_then(|v| v.as_str()) {
        Some(p) => {
            if p.is_empty() || p.len() > 255 {
                return Err(ConfigError::BadHost);
            }
            Some(p.to_string())
        }
        None => Some(DEFAULT_CA_PATH.to_string()),
    };
    let room_id = match value.get("room_id").and_then(|v| v.as_str()) {
        Some(r) => {
            if r.len() < 2 || r.len() > 255 || !r.starts_with('!') {
                return Err(ConfigError::MissingField);
            }
            Some(r.to_string())
        }
        None => None,
    };
    Ok(HomeserverConfig { hostname, ca_cert, room_id })
}

/// Load `/etc/indigo/test-config.json` (bounded, wiped after parse). Only
/// called under the `test-homeserver` feature.
pub fn load_test_config(path: &Path) -> Result<HomeserverConfig, ConfigError> {
    let meta = fs::metadata(path).map_err(|_| ConfigError::Io)?;
    if meta.len() as usize > MAX_TEST_CONFIG_BYTES {
        return Err(ConfigError::TooLarge);
    }
    let mut bytes = fs::read(path).map_err(|_| ConfigError::Io)?;
    parse_config_json(&mut bytes)
}

/// Active homeserver config: test config under `test-homeserver`, otherwise
/// the compile-time pinned host with no custom CA.
pub fn homeserver_config() -> Result<HomeserverConfig, ConfigError> {
    #[cfg(feature = "test-homeserver")]
    {
        load_test_config(Path::new(TEST_CONFIG_PATH))
    }
    #[cfg(not(feature = "test-homeserver"))]
    {
        Ok(HomeserverConfig { hostname: PINNED_HOMESERVER.to_string(), ca_cert: None, room_id: None })
    }
}

/// Decode a single standard-base64 string (with optional `=` padding).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, ConfigError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err(ConfigError::BadPem);
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for (i, chunk) in clean.chunks(4).enumerate() {
        let last = i + 1 == clean.len() / 4;
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(ConfigError::BadPem);
        }
        let mut n: u32 = 0;
        for (j, &c) in chunk.iter().enumerate() {
            let v = if c == b'=' {
                if j < 4 - pad {
                    return Err(ConfigError::BadPem);
                }
                0
            } else {
                val(c).ok_or(ConfigError::BadPem)? as u32
            };
            n = (n << 6) | v;
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// Parse every PEM `CERTIFICATE` block in `pem` into DER bytes.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, ConfigError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut current: Option<String> = None;
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == BEGIN {
            if current.is_some() {
                return Err(ConfigError::BadPem);
            }
            current = Some(String::new());
        } else if line == END {
            let body = current.take().ok_or(ConfigError::BadPem)?;
            certs.push(base64_decode(&body)?);
        } else if let Some(body) = current.as_mut() {
            body.push_str(line);
        }
    }
    if current.is_some() || certs.is_empty() {
        return Err(ConfigError::BadPem);
    }
    Ok(certs)
}

/// Load PEM certificates from a CA bundle file (bounded).
pub fn load_ca_certificates(path: &Path) -> Result<Vec<Vec<u8>>, ConfigError> {
    let meta = fs::metadata(path).map_err(|_| ConfigError::Io)?;
    if meta.len() as usize > MAX_CA_BUNDLE_BYTES {
        return Err(ConfigError::TooLarge);
    }
    let bytes = fs::read(path).map_err(|_| ConfigError::Io)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ConfigError::BadPem)?;
    parse_pem_certificates(text)
}

/// Build the rustls root store: embedded webpki roots plus, when configured,
/// the extra CA bundle (test-homeserver only).
pub fn root_store(cfg: &HomeserverConfig) -> Result<rustls::RootCertStore, ConfigError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = &cfg.ca_cert {
        let certs = load_ca_certificates(Path::new(path))?;
        for der in certs {
            roots
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|_| ConfigError::BadPem)?;
        }
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"{"hostname":"indigo-hs.test","username":"u","password":"p","unlock_passphrase":"x","room_id":"!r:x","canary_message":"c","ca_cert":"/etc/ssl/certs/ca-certificates.crt"}"#;

    #[test]
    fn parses_config_and_rejects_forbidden_hosts() {
        let mut bytes = CFG.as_bytes().to_vec();
        let cfg = parse_config_json(&mut bytes).unwrap();
        assert!(bytes.iter().all(|&b| b == 0), "config buffer wiped");
        assert_eq!(cfg.hostname, "indigo-hs.test");
        assert_eq!(cfg.ca_cert.as_deref(), Some("/etc/ssl/certs/ca-certificates.crt"));
        for host in ["matrix.org", "x.matrix.org", "localhost", "127.0.0.1"] {
            let mut b = CFG.replace("indigo-hs.test", host).into_bytes();
            assert_eq!(parse_config_json(&mut b).unwrap_err(), ConfigError::BadHost, "{host}");
        }
        let mut junk = b"nope".to_vec();
        assert_eq!(parse_config_json(&mut junk).unwrap_err(), ConfigError::BadJson);
    }

    #[test]
    fn pinned_host_is_never_matrix_org() {
        assert_ne!(PINNED_HOMESERVER, FORBIDDEN_HOST);
        assert!(!host_is_forbidden(PINNED_HOMESERVER));
        assert!(validate_host(PINNED_HOMESERVER).is_ok());
        assert!(host_is_forbidden("matrix.org"));
    }

    #[test]
    fn base64_and_pem_decoding_roundtrip() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("").unwrap_err(), ConfigError::BadPem);
        assert_eq!(base64_decode("!!!!").unwrap_err(), ConfigError::BadPem);
        let pem = "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n";
        let certs = parse_pem_certificates(pem).unwrap();
        assert_eq!(certs, vec![b"hello".to_vec()]);
        assert_eq!(parse_pem_certificates("no pem here").unwrap_err(), ConfigError::BadPem);
    }

    #[cfg(not(feature = "test-homeserver"))]
    #[test]
    fn default_config_uses_pinned_host_without_custom_ca() {
        let cfg = homeserver_config().unwrap();
        assert_eq!(cfg.hostname, PINNED_HOMESERVER);
        assert_eq!(cfg.ca_cert, None);
        assert!(root_store(&cfg).is_ok());
    }
}

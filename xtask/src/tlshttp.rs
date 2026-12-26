//! Minimal HTTPS client for the test-homeserver checks: TLS to 127.0.0.1 with
//! SNI and hostname verification against the generated test CA, HTTP/1.1 with
//! Connection: close, like the Python scripts' http.client usage.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use indigo_net::http::{self, HttpError};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub fn errno_text(e: &std::io::Error) -> String {
    let n = e.raw_os_error().unwrap_or(0);
    let t = e.to_string();
    format!("[Errno {n}] {}", t.split(" (os error").next().unwrap_or(""))
}

/// Floor for timeout values in seconds (matches the previous `.max(0.001)`).
pub const MIN_TIMEOUT_SECS: f64 = 0.001;
/// Ceiling for timeout values in seconds: one hour.
pub const MAX_TIMEOUT_SECS: f64 = 3600.0;

/// Validate and bound a timeout in seconds. Non-finite values (NaN/inf) and
/// negative values are rejected; finite values are clamped to
/// `MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS` before conversion to `Duration`.
pub fn bounded_timeout(timeout: f64) -> Result<Duration, String> {
    if !timeout.is_finite() {
        return Err("timeout must be a finite number".to_string());
    }
    if timeout < 0.0 {
        return Err("timeout must not be negative".to_string());
    }
    Ok(Duration::from_secs_f64(
        timeout.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS),
    ))
}

/// Parse a `--timeout` CLI value (seconds), rejecting non-numeric, non-finite
/// and negative values and clamping finite values to the same bounds as
/// [`bounded_timeout`].
pub fn parse_timeout(value: &str) -> Result<f64, String> {
    let parsed = value
        .trim()
        .parse::<f64>()
        .map_err(|_| format!("invalid float value: '{value}'"))?;
    if !parsed.is_finite() {
        return Err(format!("invalid float value: '{value}' (must be finite)"));
    }
    if parsed < 0.0 {
        return Err(format!(
            "invalid float value: '{value}' (must not be negative)"
        ));
    }
    Ok(parsed.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS))
}

/// Loads the CA file. Err carries a message shaped like the Python failure.
pub fn client_config(ca_path: &str) -> Result<Arc<ClientConfig>, String> {
    let pem = std::fs::read(ca_path).map_err(|e| format!("{}: '{}'", errno_text(&e), ca_path))?;
    let mut roots = RootCertStore::empty();
    let mut any = false;
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| format!("{e}"))?;
        roots.add(cert).map_err(|e| format!("{e}"))?;
        any = true;
    }
    if !any {
        return Err("no certificate found".to_string());
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols.clear();
    Ok(Arc::new(cfg))
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// Content-Type header value, "" when absent (http.client getheader default).
    pub content_type: String,
    pub tls_version: String,
}

/// Bounded HTTP response cap for xtask's test-homeserver client (larger than
/// the guest proxy cap so sync/probe responses fit).
const MAX_TLSHTTP_RESPONSE: usize = 8 * 1024 * 1024;

/// Strictly parse one complete raw HTTP response using the same hardened
/// parser as indigo-net (exact HTTP/1.0 or HTTP/1.1 status line, duplicate /
/// conflicting Content-Length and TE+CL rejection, strict headers/chunked
/// framing, and TLS EOF handling).
pub(crate) fn parse_response(raw: &[u8], eof_clean: bool) -> Result<http::HttpResponse, String> {
    http::parse_response_bounded(raw, MAX_TLSHTTP_RESPONSE, MAX_TLSHTTP_RESPONSE, eof_clean)
        .map_err(|e| e.as_str().to_string())
}

/// Read a bounded HTTP response from a TLS/stream reader, preserving the
/// distinction between clean EOF (`Ok(0)` / close_notify) and unexpected EOF
/// (`UnexpectedEof`, e.g. TCP closed without TLS close_notify), then parse it
/// strictly.
fn read_response<R: Read>(
    reader: &mut R,
    deadline: Instant,
) -> Result<http::HttpResponse, HttpError> {
    http::read_and_parse_response(reader, MAX_TLSHTTP_RESPONSE, MAX_TLSHTTP_RESPONSE, deadline)
}

#[allow(clippy::too_many_arguments)]
pub fn request(
    cfg: &Arc<ClientConfig>,
    host: &str,
    port: u16,
    server_name: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, String)],
    user_agent: &str,
    timeout: f64,
) -> Result<Response, String> {
    let t = bounded_timeout(timeout)?;
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    let tcp = TcpStream::connect_timeout(&addr, t).map_err(|e| errno_text(&e))?;
    let _ = tcp.set_read_timeout(Some(t));
    let _ = tcp.set_write_timeout(Some(t));
    let name = ServerName::try_from(server_name.to_string()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(cfg.clone(), name).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, tcp);

    let mut headers = vec![
        format!("{method} {path} HTTP/1.1"),
        format!("Host: {server_name}"),
        "Accept: application/json".to_string(),
        format!("User-Agent: {user_agent}"),
        "Connection: close".to_string(),
    ];
    for (k, v) in extra_headers {
        headers.push(format!("{k}: {v}"));
    }
    let payload = body.unwrap_or(&[]);
    if body.is_some() {
        headers.push("Content-Type: application/json".to_string());
        headers.push(format!("Content-Length: {}", payload.len()));
    }
    let mut req = headers.join("\r\n").into_bytes();
    req.extend_from_slice(b"\r\n\r\n");
    req.extend_from_slice(payload);
    tls.write_all(&req).map_err(|e| e.to_string())?;
    tls.flush().map_err(|e| e.to_string())?;
    let version = match tls.conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "unknown",
    }
    .to_string();
    let deadline = Instant::now() + t;
    let parsed = read_response(&mut tls, deadline).map_err(|e| e.as_str().to_string())?;
    Ok(Response {
        status: parsed.status,
        body: parsed.body.to_vec(),
        tls_version: version,
        content_type: parsed.content_type.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_timeout_rejects_non_finite_negative_and_garbage() {
        for bad in [
            "NaN", "nan", "inf", "-inf", "1e309", "-1", "-0.5", "abc", "",
        ] {
            assert!(parse_timeout(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn parse_timeout_clamps_extremes_and_accepts_normal_values() {
        assert_eq!(parse_timeout("15").unwrap(), 15.0);
        assert_eq!(parse_timeout(" 0.5 ").unwrap(), 0.5);
        assert_eq!(parse_timeout("0").unwrap(), MIN_TIMEOUT_SECS);
        assert_eq!(parse_timeout("1e300").unwrap(), MAX_TIMEOUT_SECS);
        assert_eq!(parse_timeout("100000").unwrap(), MAX_TIMEOUT_SECS);
    }

    #[test]
    fn bounded_timeout_rejects_invalid_and_bounds_finite_values() {
        assert!(bounded_timeout(f64::NAN).is_err());
        assert!(bounded_timeout(f64::INFINITY).is_err());
        assert!(bounded_timeout(f64::NEG_INFINITY).is_err());
        assert!(bounded_timeout(-0.1).is_err());
        assert_eq!(bounded_timeout(15.0).unwrap(), Duration::from_secs(15));
        assert_eq!(
            bounded_timeout(0.0).unwrap(),
            Duration::from_secs_f64(MIN_TIMEOUT_SECS)
        );
        assert_eq!(
            bounded_timeout(f64::MAX).unwrap(),
            Duration::from_secs_f64(MAX_TIMEOUT_SECS)
        );
        assert_eq!(
            bounded_timeout(1e300).unwrap(),
            Duration::from_secs_f64(MAX_TIMEOUT_SECS)
        );
    }

    #[test]
    fn strict_http_parser_rejects_bad_version_and_smuggling() {
        for raw in [
            b"HTTP/1.10 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
            b"HTTP/1.1x 200 OK\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n"
                .to_vec(),
            b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n".to_vec(),
        ] {
            assert!(parse_response(&raw, true).is_err());
        }
        let ok = parse_response(
            b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            true,
        )
        .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body.as_slice(), b"{}");
        assert_eq!(ok.content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn tls_unexpected_eof_without_close_notify_is_fail_closed() {
        struct EofReader {
            data: Vec<u8>,
            pos: usize,
            eof: Option<std::io::ErrorKind>,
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
        let run = |raw: &[u8], eof: Option<std::io::ErrorKind>| {
            let mut reader = EofReader {
                data: raw.to_vec(),
                pos: 0,
                eof,
            };
            read_response(&mut reader, Instant::now() + Duration::from_secs(5))
        };
        let close_delimited = b"HTTP/1.1 200 OK\r\n\r\npartial".to_vec();
        assert_eq!(
            run(&close_delimited, Some(std::io::ErrorKind::UnexpectedEof)),
            Err(HttpError::UnexpectedEof)
        );
        assert_eq!(
            run(&close_delimited, None).unwrap().body.as_slice(),
            b"partial"
        );
        let truncated_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".to_vec();
        assert_eq!(
            run(&truncated_cl, Some(std::io::ErrorKind::UnexpectedEof)),
            Err(HttpError::BadContentLength)
        );
        let truncated_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n".to_vec();
        assert_eq!(
            run(&truncated_chunked, Some(std::io::ErrorKind::UnexpectedEof)),
            Err(HttpError::BadChunked)
        );
        let complete_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        assert_eq!(
            run(&complete_cl, Some(std::io::ErrorKind::UnexpectedEof))
                .unwrap()
                .body
                .as_slice(),
            b"hello"
        );
        let complete_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec();
        assert_eq!(
            run(&complete_chunked, None).unwrap().body.as_slice(),
            b"hello"
        );
    }
}

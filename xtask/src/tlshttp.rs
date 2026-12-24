//! Minimal HTTPS client for the test-homeserver checks: TLS to 127.0.0.1 with
//! SNI and hostname verification against the generated test CA, HTTP/1.1 with
//! Connection: close, like the Python scripts' http.client usage.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub fn errno_text(e: &std::io::Error) -> String {
    let n = e.raw_os_error().unwrap_or(0);
    let t = e.to_string();
    format!("[Errno {n}] {}", t.split(" (os error").next().unwrap_or(""))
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

fn dechunk(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let Some(j) = b[i..].windows(2).position(|w| w == b"\r\n") else { break };
        let line = String::from_utf8_lossy(&b[i..i + j]);
        let n = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        let start = i + j + 2;
        out.extend_from_slice(&b[start..(start + n).min(b.len())]);
        i = start + n + 2;
    }
    out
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
    let t = Duration::from_secs_f64(timeout.max(0.001));
    let addr = (host, port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("no address")?;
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
    let mut raw = Vec::new();
    // A peer closing without close_notify shows up as UnexpectedEof; treat the
    // bytes received so far as the response, as http.client does.
    match tls.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(e) => {
            if raw.is_empty() {
                return Err(e.to_string());
            }
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad response")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut rbody = raw[split + 4..].to_vec();
    let content_type = head
        .split("\r\n")
        .skip(1)
        .find(|l| l.split_once(':').map(|(k, _)| k.trim().eq_ignore_ascii_case("content-type")).unwrap_or(false))
        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
        .unwrap_or_default();
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        rbody = dechunk(&rbody);
    }
    Ok(Response { status, body: rbody, tls_version: version, content_type })
}

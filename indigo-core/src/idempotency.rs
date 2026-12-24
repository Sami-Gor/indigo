//! Stage 3 idempotency helpers: UUIDv4 transaction ids and retry
//! classification (at-least-once transport; stable txn id gives
//! effectively-once user-visible delivery with homeserver deduplication).
#![forbid(unsafe_code)]

pub const TXN_ID_LEN: usize = 36;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryClass {
    Success,
    Retryable,
    AuthBlocked,
    Terminal,
}

impl RetryClass {
    pub fn as_str(self) -> &'static str {
        match self {
            RetryClass::Success => "success",
            RetryClass::Retryable => "retryable",
            RetryClass::AuthBlocked => "auth_blocked",
            RetryClass::Terminal => "terminal",
        }
    }
}

/// Generate a lowercase UUIDv4 string using existing `getrandom` (no new
/// crypto primitive). Generated once at enqueue and never regenerated.
pub fn new_txn_id() -> Result<String, &'static str> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| "txn_entropy")?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    let mut out = String::with_capacity(TXN_ID_LEN);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

/// Validate canonical lowercase UUIDv4 formatting.
pub fn is_valid_txn_id(s: &str) -> bool {
    if s.len() != TXN_ID_LEN {
        return false;
    }
    let b = s.as_bytes();
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !matches!(*byte, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    b[14] == b'4' && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

/// Classify an HTTP send response.
/// - 2xx: success
/// - 429 and 5xx: retryable
/// - 401/403: auth-blocked (pause queue, no attempt consumed)
/// - every other 4xx (and unknown non-success): terminal
pub fn classify_http_status(status: u16) -> RetryClass {
    match status {
        200..=299 => RetryClass::Success,
        429 | 500..=599 => RetryClass::Retryable,
        401 | 403 => RetryClass::AuthBlocked,
        _ => RetryClass::Terminal,
    }
}

/// Classify a transport/IPC error code used when no HTTP status is available.
pub fn classify_error_code(code: &str) -> RetryClass {
    match code {
        "E_CONNECT" | "E_DNS" | "E_TLS" | "E_TIMEOUT" | "E_BUSY" | "E_IO" => RetryClass::Retryable,
        "E_AUTH_REQUIRED" => RetryClass::AuthBlocked,
        _ => RetryClass::Terminal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txn_id_is_uuidv4_and_distinct() {
        let a = new_txn_id().unwrap();
        let b = new_txn_id().unwrap();
        assert_eq!(a.len(), TXN_ID_LEN);
        assert!(is_valid_txn_id(&a), "{a}");
        assert!(is_valid_txn_id(&b), "{b}");
        assert_ne!(a, b);
        assert!(!is_valid_txn_id(&a.to_uppercase()));
        assert!(!is_valid_txn_id("not-a-txn"));
        assert!(!is_valid_txn_id(&format!("{}x", &a[..TXN_ID_LEN - 1])));
    }

    #[test]
    fn http_status_retry_classification_table() {
        let cases = [
            (200, RetryClass::Success),
            (204, RetryClass::Success),
            (429, RetryClass::Retryable),
            (500, RetryClass::Retryable),
            (502, RetryClass::Retryable),
            (503, RetryClass::Retryable),
            (599, RetryClass::Retryable),
            (401, RetryClass::AuthBlocked),
            (403, RetryClass::AuthBlocked),
            (400, RetryClass::Terminal),
            (404, RetryClass::Terminal),
            (413, RetryClass::Terminal),
            (422, RetryClass::Terminal),
        ];
        for (status, want) in cases {
            assert_eq!(classify_http_status(status), want, "status {status}");
        }
    }

    #[test]
    fn error_code_retry_classification_table() {
        for code in ["E_CONNECT", "E_DNS", "E_TLS", "E_TIMEOUT", "E_BUSY", "E_IO"] {
            assert_eq!(classify_error_code(code), RetryClass::Retryable, "{code}");
        }
        assert_eq!(classify_error_code("E_AUTH_REQUIRED"), RetryClass::AuthBlocked);
        assert_eq!(classify_error_code("E_PATH_NOT_ALLOWED"), RetryClass::Terminal);
        assert_eq!(classify_error_code("E_QUEUE_FULL"), RetryClass::Terminal);
        assert_eq!(RetryClass::Retryable.as_str(), "retryable");
    }
}

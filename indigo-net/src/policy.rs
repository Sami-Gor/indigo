//! Stage 1 IPC peer allow-list and proxy path allow-list for indigo-net.
//!
//! - Peers: only the boot-image app named in [`ALLOWED_PEERS`] (currently only
//!   `indigo-core`) may talk to indigo-net. The runtime-injected identity line
//!   is parsed and checked against this explicit allow-list.
//! - Paths: only the exact Matrix paths in [`ALLOWED_PATHS`] may be proxied.
//!   Everything else (arbitrary paths, traversal, query strings, fragments,
//!   percent-encoding, duplicate slashes, backslashes, control bytes) is
//!   rejected.
#![forbid(unsafe_code)]
use std::fmt;

/// Boot-image IPC peers indigo-net accepts.
pub const ALLOWED_PEERS: &[&str] = &["indigo-core"];

/// Exact Matrix paths indigo-net may proxy in Stage 1.
pub const ALLOWED_PATHS: &[&str] = &["/_matrix/client/versions"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    NotUtf8,
    BadFormat,
    PeerNotAllowed(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityError::NotUtf8 => write!(f, "identity line is not UTF-8"),
            IdentityError::BadFormat => write!(f, "identity line format invalid"),
            IdentityError::PeerNotAllowed(p) => write!(f, "peer {p} is not in the allow-list"),
        }
    }
}

/// Parse the runtime-injected IPC identity line `violet-ipc 1 <peer>\n` and
/// return the peer only if it is on [`ALLOWED_PEERS`].
pub fn check_peer_identity_line(line: &[u8]) -> Result<&str, IdentityError> {
    let s = std::str::from_utf8(line).map_err(|_| IdentityError::NotUtf8)?;
    let s = s.strip_suffix('\n').ok_or(IdentityError::BadFormat)?;
    let mut parts = s.split(' ');
    if parts.next() != Some("violet-ipc") {
        return Err(IdentityError::BadFormat);
    }
    if parts.next() != Some("1") {
        return Err(IdentityError::BadFormat);
    }
    let peer = parts.next().filter(|p| !p.is_empty()).ok_or(IdentityError::BadFormat)?;
    if parts.next().is_some() {
        return Err(IdentityError::BadFormat);
    }
    if !ALLOWED_PEERS.contains(&peer) {
        return Err(IdentityError::PeerNotAllowed(peer.to_string()));
    }
    Ok(peer)
}

/// Whether `path` may be forwarded by the Stage 1 proxy. Exact allow-list
/// match only, with explicit syntax/traversal rejection.
pub fn is_allowed_proxy_path(path: &str) -> bool {
    if path.is_empty() || path.len() > crate::framing::MAX_PATH {
        return false;
    }
    if path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return false;
    }
    if path.contains("..")
        || path.contains('%')
        || path.contains('\\')
        || path.contains("//")
        || path.contains('?')
        || path.contains('#')
        || path.contains('@')
    {
        return false;
    }
    ALLOWED_PATHS.contains(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_allow_list_accepts_only_indigo_core() {
        assert_eq!(check_peer_identity_line(b"violet-ipc 1 indigo-core\n"), Ok("indigo-core"));
        for bad in [
            &b"violet-ipc 1 ipc-rogue\n"[..],
            b"violet-ipc 1 ipc-net\n",
            b"violet-ipc 1 indigo-core-2\n",
            b"violet-ipc 1 indigo-nett\n",
            b"violet-ipc 1 INDIGO-CORE\n",
            b"violet-ipc 1 indigo-core\nx\n",
            b"violet-ipc 2 indigo-core\n",
            b"violet-ipc indigo-core\n",
            b"violet-ipc 1\n",
            b"violet-ipc 1 \n",
            b"violet-ipc 1 indigo-core",
            b"violet-ipc 1  indigo-core\n",
            b"violet-ipc 1 indigo-core extra\n",
            b"other 1 indigo-core\n",
            b"violet-ipc 1 \xff\n",
            b"",
            b"\n",
        ] {
            assert!(check_peer_identity_line(bad).is_err(), "{bad:?}");
        }
        // Rejected peers are reported distinctly from malformed lines.
        assert_eq!(
            check_peer_identity_line(b"violet-ipc 1 ipc-rogue\n"),
            Err(IdentityError::PeerNotAllowed("ipc-rogue".to_string()))
        );
        assert_eq!(ALLOWED_PEERS, &["indigo-core"]);
    }

    #[test]
    fn proxy_path_allow_list_accepts_approved_and_rejects_others() {
        assert!(is_allowed_proxy_path("/_matrix/client/versions"));
        for bad in [
            "",
            "/",
            "relative",
            "/_matrix",
            "/_matrix/client",
            "/_matrix/client/versions/",
            "/_matrix/client/versions//",
            "/_matrix/client/versions/../admin",
            "/_matrix/client/versions/..",
            "/_matrix/client/../versions",
            "/_matrix/../_matrix/client/versions",
            "/_matrix/client/versions/../../../etc/passwd",
            "/_matrix/client/versions?access_token=secret",
            "/_matrix/client/versions?",
            "/_matrix/client/versions#frag",
            "/_matrix/client/versions%2f..%2fadmin",
            "/_matrix/%2e%2e/client/versions",
            "/_matrix/client/versions%00",
            "/_matrix/client/versions\\..",
            "//_matrix/client/versions",
            "/_matrix/client/versions@evil",
            "/_matrix/client/versions\n",
            "/_matrix/client/versions\r\nX: y",
            "/_matrix/client/versions ",
            " /_matrix/client/versions",
            "https://matrix.org/_matrix/client/versions",
            "/_matrix/client/versions/_matrix/client/versions",
            "/_matrix/client/v3/versions",
            "/_matrix/client/versions2",
            "/_matrix/client/versions/." ,
        ] {
            assert!(!is_allowed_proxy_path(bad), "{bad:?}");
        }
        // The single approved path is exactly the versions endpoint.
        assert_eq!(ALLOWED_PATHS, &["/_matrix/client/versions"]);
    }
}

/// Stage 2 Checkpoint 3 exact endpoints proxied on behalf of indigo-core.
/// Query strings, fragments, `%`, `..`, `//`, backslashes, control bytes and
/// `@` are rejected before this list is consulted.
pub const ALLOWED_CP3_GET_PATH: &str = "/_matrix/client/v3/account/whoami";
pub const ALLOWED_CP3_POST_PATHS: &[&str] = &[
    "/_matrix/client/v3/login",
    "/_matrix/client/v3/keys/upload",
    "/_matrix/client/v3/keys/query",
];

/// Strict path syntax check shared by the CP3 allow-list.
pub fn cp3_path_syntax_ok(path: &str) -> bool {
    if path.is_empty() || path.len() > crate::protocol::MAX_PATH {
        return false;
    }
    if !path.starts_with('/') {
        return false;
    }
    if path.bytes().any(|b| b.is_ascii_control() || b == b' ' || b > 0x7e) {
        return false;
    }
    if path.contains("..")
        || path.contains('%')
        || path.contains('\\')
        || path.contains("//")
        || path.contains('?')
        || path.contains('#')
        || path.contains('@')
    {
        return false;
    }
    true
}

/// Whether `(method, path)` is one of the exact CP3 endpoints. GET is allowed
/// only for whoami; POST only for login / keys upload / keys query; every
/// other method/path combination fails closed.
pub fn is_allowed_cp3_path(method: u8, path: &str) -> bool {
    if !cp3_path_syntax_ok(path) {
        return false;
    }
    match method {
        crate::protocol::METHOD_GET => path == ALLOWED_CP3_GET_PATH,
        crate::protocol::METHOD_POST => ALLOWED_CP3_POST_PATHS.contains(&path),
        _ => false,
    }
}

#[cfg(test)]
mod cp3_tests {
    use super::*;
    use crate::protocol::{METHOD_GET, METHOD_POST, METHOD_PUT};

    #[test]
    fn cp3_allow_list_is_exact_and_method_scoped() {
        assert!(is_allowed_cp3_path(METHOD_POST, "/_matrix/client/v3/login"));
        assert!(is_allowed_cp3_path(METHOD_GET, "/_matrix/client/v3/account/whoami"));
        assert!(is_allowed_cp3_path(METHOD_POST, "/_matrix/client/v3/keys/upload"));
        assert!(is_allowed_cp3_path(METHOD_POST, "/_matrix/client/v3/keys/query"));
        // Wrong methods fail closed.
        assert!(!is_allowed_cp3_path(METHOD_GET, "/_matrix/client/v3/login"));
        assert!(!is_allowed_cp3_path(METHOD_POST, "/_matrix/client/v3/account/whoami"));
        assert!(!is_allowed_cp3_path(METHOD_PUT, "/_matrix/client/v3/login"));
        // Not on the list / malformed / traversal / query fail closed.
        for (m, p) in [
            (METHOD_GET, "/_matrix/client/v3/sync"),
            (METHOD_POST, "/_matrix/client/v3/login?x=1"),
            (METHOD_POST, "/_matrix/client/v3/login/../sync"),
            (METHOD_POST, "/_matrix/client//v3/login"),
            (METHOD_POST, "/_matrix/client/v3/login#frag"),
            (METHOD_POST, "/_matrix/client/v3/login%2f"),
            (METHOD_POST, "/_matrix/client/v3/login "),
            (METHOD_POST, ""),
            (METHOD_POST, "login"),
        ] {
            assert!(!is_allowed_cp3_path(m, p), "must reject ({m}, {p:?})");
        }
        // No CP3 endpoint targets matrix.org.
        assert!(!ALLOWED_CP3_GET_PATH.contains("matrix.org"));
        for p in ALLOWED_CP3_POST_PATHS {
            assert!(!p.contains("matrix.org"));
        }
    }
}

/// Stage 3 E2E (QEMU-only `e2e-proof` feature): the single bounded room-send
/// target for the configured throwaway test room. Only PUT
/// `m.room.encrypted` events with a bounded transaction id suffix are allowed;
/// every other method, room, event type, path or suffix fails closed. The
/// room id comes from the injected `/etc/indigo/test-config.json` and is never
/// logged.
pub fn is_allowed_e2e_send_target(method: u8, target: &str, room_id: &str) -> bool {
    if method != crate::protocol::METHOD_PUT {
        return false;
    }
    if room_id.len() < 2
        || room_id.len() > 255
        || !room_id.starts_with('!')
        || !room_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b':' | b'-' | b'_' | b'.' | b'=' | b'+'))
    {
        return false;
    }
    if !cp3_path_syntax_ok(target) {
        return false;
    }
    let prefix = format!("/_matrix/client/v3/rooms/{room_id}/send/m.room.encrypted/");
    let Some(txn) = target.strip_prefix(&prefix) else {
        return false;
    };
    !txn.is_empty()
        && txn.len() <= 64
        && txn.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Stage 2 Checkpoint 4: classic `/sync` (GET-only) with a strictly bounded
/// query string. The path must be exactly `/sync`; query parameters are
/// limited to `timeout` (decimal ms <= 5000), `since` (opaque cursor, URL-safe
/// chars, <= 1024), `filter` (URL-encoded minimal filter JSON, <= 1024),
/// `full_state` and `set_presence` (`true`/`false`). No fragments, no
/// path traversal, no duplicate slashes, no `@`, no control bytes.
pub const SYNC_PATH: &str = "/_matrix/client/v3/sync";
pub const MAX_SYNC_QUERY: usize = 2048;
pub const MAX_SYNC_SINCE: usize = 1024;

fn valid_url_value(v: &str) -> bool {
    !v.is_empty()
        && v.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'%' | b'+' | b':')
        })
}

/// Whether `target` is an allowed CP4 `/sync` GET target (path + optional
/// strictly validated query string). Returns false for any other method or
/// malformed/oversized target.
pub fn is_allowed_cp4_sync_target(method: u8, target: &str) -> bool {
    if method != crate::protocol::METHOD_GET {
        return false;
    }
    if target.len() > MAX_SYNC_QUERY {
        return false;
    }
    if target.bytes().any(|b| b.is_ascii_control() || b == b' ' || b > 0x7e) {
        return false;
    }
    if target.contains('#') || target.contains("..") || target.contains("//") || target.contains('@') {
        return false;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if path != SYNC_PATH {
        return false;
    }
    if query.is_empty() {
        // Bare `/sync` is allowed; a trailing `?` with empty query is not.
        return !target.ends_with('?');
    }
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return false;
        };
        if !valid_url_value(v) {
            return false;
        }
        match k {
            "timeout" => {
                if v.is_empty() || v.len() > 4 || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                let Ok(ms) = v.parse::<u32>() else {
                    return false;
                };
                if ms > crate::protocol::MAX_SYNC_TIMEOUT_MS as u32 {
                    return false;
                }
            }
            "since" => {
                if v.len() > MAX_SYNC_SINCE {
                    return false;
                }
            }
            "filter" => {
                if v.len() > 1024 {
                    return false;
                }
            }
            "full_state" | "set_presence" => {
                if v != "true" && v != "false" {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod cp4_sync_tests {
    use super::*;
    use crate::protocol::{METHOD_GET, METHOD_POST};

    #[test]
    fn sync_target_is_get_only_and_query_bounded() {
        assert!(is_allowed_cp4_sync_target(METHOD_GET, SYNC_PATH));
        assert!(is_allowed_cp4_sync_target(
            METHOD_GET,
            "/_matrix/client/v3/sync?timeout=0&since=abc-123&filter=%7B%7D"
        ));
        assert!(is_allowed_cp4_sync_target(METHOD_GET, "/_matrix/client/v3/sync?full_state=false"));
        // POST /sync is refused (Synapse returns 405 for POST /sync).
        assert!(!is_allowed_cp4_sync_target(METHOD_POST, SYNC_PATH));
        // Bad targets/queries fail closed.
        for bad in [
            "/_matrix/client/v3/sync?",
            "/_matrix/client/v3/sync?timeout=99999",
            "/_matrix/client/v3/sync?timeout=abc",
            "/_matrix/client/v3/sync?unknown=1",
            "/_matrix/client/v3/sync?since=",
            "/_matrix/client/v3/sync?since=a b",
            "/_matrix/client/v3/sync?filter=../x",
            "/_matrix/client/v3/sync#frag",
            "/_matrix/client/v3/sync/../x",
            "/_matrix/client/v3/sync?full_state=maybe",
            "/_matrix/client/v3/sync?since=x&since=y&bad",
        ] {
            assert!(!is_allowed_cp4_sync_target(METHOD_GET, bad), "must reject {bad:?}");
        }
        let long_since = format!("/_matrix/client/v3/sync?since={}", "a".repeat(MAX_SYNC_SINCE + 1));
        assert!(!is_allowed_cp4_sync_target(METHOD_GET, &long_since));
        assert!(!SYNC_PATH.contains("matrix.org"));
    }
}

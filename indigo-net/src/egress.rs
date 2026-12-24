//! Egress guard: allow only public unicast destinations.
//! Blocks loopback (127/8, ::1), RFC1918 private (10/8, 172.16/12,
//! 192.168/16), link-local (169.254/16, fe80::/10), CGNAT (100.64/10),
//! unspecified, multicast/reserved and IPv4-mapped private addresses.
//!
//! VioletOS's own runtime-resolver stand-in range 198.18.0.0/15 (RFC 2544
//! benchmarking space) is BLOCKED in the default/release build. The QEMU-only
//! build feature `violetos-standin` (off by default, enabled only by
//! `scripts/build-stage1-aarch64.sh` for the QEMU proof image) allows it
//! because the QEMU network bridge/relay maps it back to the resolved
//! hostname; it is documented as a QEMU-only platform exception.
//!
//! DNS rebinding defence: the pure validation in this module checks EVERY
//! A and AAAA answer (any blocked answer rejects the whole resolution) and
//! resolution happens exactly once; the returned address is pinned and is
//! the only address ever connected to (never re-resolved after validation).
#![forbid(unsafe_code)]
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Name of the QEMU-only Cargo feature that permits the VioletOS resolver
/// stand-in range. Default and release builds do not enable it.
pub const VIOLETOS_STANDIN_FEATURE: &str = "violetos-standin";

/// Whether this build permits the VioletOS runtime-resolver stand-in range.
pub fn standin_allowed() -> bool {
    cfg!(feature = "violetos-standin")
}

/// The guard's verdict with a short reason for logs.
pub fn block_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => block_reason_v4(v4),
        IpAddr::V6(v6) => block_reason_v6(v6),
    }
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    block_reason(ip).is_some()
}

pub fn is_stand_in_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

pub fn block_reason_v4(v4: Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, _d] = v4.octets();
    // 198.18.0.0/15 is RFC 2544 benchmarking space. In the QEMU proof build
    // only, VioletOS's bounded resolver returns a stand-in in this range for
    // every public hostname and the QEMU bridge/relay translates it back to
    // that name. Default/release builds must block it.
    if is_stand_in_v4(v4) {
        if cfg!(feature = "violetos-standin") {
            return None;
        }
        return Some("benchmarking");
    }
    if a == 0 {
        return Some("unspecified");
    }
    if a == 10 {
        return Some("private");
    }
    if a == 100 && (b & 0xc0) == 64 {
        return Some("cgnat");
    }
    if a == 127 {
        return Some("loopback");
    }
    if a == 169 && b == 254 {
        return Some("link-local");
    }
    if a == 172 && (b & 0xf0) == 16 {
        return Some("private");
    }
    if a == 192 && b == 168 {
        return Some("private");
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return Some("reserved");
    }
    if a == 198 && b == 51 && c == 100 {
        return Some("documentation");
    }
    if a == 203 && b == 0 && c == 113 {
        return Some("documentation");
    }
    if a >= 224 {
        return Some(if a == 255 { "broadcast" } else if a >= 240 { "reserved" } else { "multicast" });
    }
    None
}

pub fn block_reason_v6(v6: Ipv6Addr) -> Option<&'static str> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return block_reason_v4(v4);
    }
    let seg = v6.segments();
    if seg == [0; 8] {
        return Some("unspecified");
    }
    if seg == [0, 0, 0, 0, 0, 0, 0, 1] {
        return Some("loopback");
    }
    if (seg[0] & 0xfe00) == 0xfc00 {
        return Some("private");
    }
    if (seg[0] & 0xffc0) == 0xfe80 {
        return Some("link-local");
    }
    if (seg[0] & 0xffc0) == 0xfec0 {
        return Some("site-local");
    }
    if (seg[0] & 0xff00) == 0xff00 {
        return Some("multicast");
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return Some("documentation");
    }
    None
}

/// Validate a complete DNS answer set (ALL A and AAAA answers).
/// Every answer must pass the guard; returns the first allowed address in
/// answer order as the address to pin. Empty answer sets are rejected.
pub fn validate_answers(answers: &[IpAddr]) -> Result<IpAddr, &'static str> {
    if answers.is_empty() {
        return Err("no A/AAAA records");
    }
    for ip in answers {
        if let Some(reason) = block_reason(*ip) {
            return Err(reason);
        }
    }
    Ok(answers[0])
}

/// Validate a DNS A answer list: all addresses must pass the guard.
/// Returns the first allowed address, or the offending reason.
pub fn pick_guarded(answers: &[Ipv4Addr]) -> Result<Ipv4Addr, &'static str> {
    if answers.is_empty() {
        return Err("no A records");
    }
    let ips: Vec<IpAddr> = answers.iter().map(|ip| IpAddr::V4(*ip)).collect();
    validate_answers(&ips).map(|ip| match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => unreachable!("A-only answer list"),
    })
}

/// Resolution failures from [`resolve_target`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    InvalidHost,
    Dns(String),
    Blocked { resolved: IpAddr, reason: &'static str },
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolveError::InvalidHost => write!(f, "invalid hostname"),
            ResolveError::Dns(e) => write!(f, "dns error: {e}"),
            ResolveError::Blocked { resolved, reason } => {
                write!(f, "blocked {resolved}: {reason}")
            }
        }
    }
}

/// Whether `host` is syntactically acceptable as a DNS name (non-literal).
pub fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'/' || b == b'@')
}

/// Resolve `host` to the single pinned IP that must be connected to.
///
/// - A literal IPv4/IPv6 address is checked directly and returned as-is
///   (the lookup closure is never called).
/// - A hostname is passed to `lookup` EXACTLY ONCE. Every A and AAAA answer
///   is validated; a single blocked answer rejects the whole resolution.
/// - The returned IP is the validated address to pin. Callers must connect
///   to this SocketAddr only and must never resolve `host` again.
pub fn resolve_target<F>(host: &str, lookup: F) -> Result<IpAddr, ResolveError>
where
    F: FnOnce(&str) -> Result<Vec<IpAddr>, String>,
{
    if let Ok(ip) = host.parse::<IpAddr>() {
        if let Some(reason) = block_reason(ip) {
            return Err(ResolveError::Blocked { resolved: ip, reason });
        }
        return Ok(ip);
    }
    if !valid_hostname(host) {
        return Err(ResolveError::InvalidHost);
    }
    let answers = lookup(host).map_err(ResolveError::Dns)?;
    if answers.is_empty() {
        return Err(ResolveError::Dns("no A/AAAA records".to_string()));
    }
    validate_answers(&answers).map_err(|reason| ResolveError::Blocked { resolved: answers[0], reason })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn any(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn blocks_private_loopback_linklocal_and_reserved() {
        for (s, want) in [
            ("0.0.0.0", "unspecified"),
            ("10.0.0.1", "private"),
            ("10.255.255.255", "private"),
            ("100.64.0.1", "cgnat"),
            ("127.0.0.1", "loopback"),
            ("127.255.255.254", "loopback"),
            ("169.254.169.254", "link-local"),
            ("172.16.0.1", "private"),
            ("172.31.255.255", "private"),
            ("192.168.1.1", "private"),
            ("192.0.2.5", "reserved"),
            ("198.51.100.7", "documentation"),
            ("203.0.113.9", "documentation"),
            ("224.0.0.1", "multicast"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "broadcast"),
            ("::", "unspecified"),
            ("::1", "loopback"),
            ("fc00::1", "private"),
            ("fd12:3456::1", "private"),
            ("fe80::1", "link-local"),
            ("ff02::1", "multicast"),
            ("::ffff:127.0.0.1", "loopback"),
            ("::ffff:10.0.0.1", "private"),
            ("::ffff:169.254.169.254", "link-local"),
        ] {
            assert_eq!(block_reason(any(s)), Some(want), "{s}");
            assert!(is_blocked_ip(any(s)), "{s}");
        }
    }

    #[test]
    fn allows_public_addresses() {
        for s in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
            assert!(!is_blocked_ip(any(s)), "{s}");
        }
    }

    /// Default/release build (feature `violetos-standin` off): the VioletOS
    /// resolver stand-in range 198.18.0.0/15 must be blocked.
    #[cfg(not(feature = "violetos-standin"))]
    #[test]
    fn default_build_blocks_violetos_standin_range() {
        assert!(!standin_allowed());
        for s in ["198.18.0.5", "198.18.0.1", "198.19.255.254", "::ffff:198.18.0.5"] {
            assert_eq!(block_reason(any(s)), Some("benchmarking"), "{s}");
            assert!(is_blocked_ip(any(s)), "{s}");
        }
        // Both the low and high end of 198.18.0.0/15.
        for ip in ["198.18.0.0", "198.19.255.255"] {
            assert!(is_blocked_ip(any(ip)), "{ip}");
        }
        // 198.20.0.0 is outside the stand-in range and stays public.
        assert!(!is_blocked_ip(any("198.20.0.1")));
        // Mixed public + stand-in DNS answer is rejected as a whole.
        let answers = [Ipv4Addr::new(93, 184, 216, 34), Ipv4Addr::new(198, 18, 0, 5)];
        assert_eq!(pick_guarded(&answers), Err("benchmarking"));
        assert_eq!(
            resolve_target("example.invalid", |_| Ok(vec![any("93.184.216.34"), any("198.18.0.5")])),
            Err(ResolveError::Blocked { resolved: any("93.184.216.34"), reason: "benchmarking" })
        );
        // Literal stand-in is blocked without any lookup.
        assert_eq!(
            resolve_target("198.18.0.5", |_| panic!("literal must not resolve")),
            Err(ResolveError::Blocked { resolved: any("198.18.0.5"), reason: "benchmarking" })
        );
    }

    /// QEMU-only build (feature `violetos-standin` on): the stand-in range is
    /// allowed so the QEMU proxy test can resolve public hostnames.
    #[cfg(feature = "violetos-standin")]
    #[test]
    fn qemu_feature_allows_violetos_standin_range() {
        assert!(standin_allowed());
        for s in ["198.18.0.5", "198.18.0.1", "198.19.255.254", "::ffff:198.18.0.5"] {
            assert_eq!(block_reason(any(s)), None, "{s}");
            assert!(!is_blocked_ip(any(s)), "{s}");
        }
        let answers = [Ipv4Addr::new(198, 18, 0, 5)];
        assert_eq!(pick_guarded(&answers), Ok(Ipv4Addr::new(198, 18, 0, 5)));
        let answers = [Ipv4Addr::new(93, 184, 216, 34), Ipv4Addr::new(127, 0, 0, 1)];
        assert_eq!(pick_guarded(&answers), Err("loopback"));
        assert_eq!(
            resolve_target("matrix.org", |_| Ok(vec![any("198.18.0.5")])),
            Ok(any("198.18.0.5"))
        );
    }

    /// DNS rebinding (a): a hostname with mixed public and private A/AAAA
    /// records is rejected as a whole, whichever family carries the bad one.
    #[test]
    fn mixed_public_and_private_a_and_aaaa_answers_rejected() {
        // A: public then private -> rejected.
        assert_eq!(
            validate_answers(&[any("93.184.216.34"), any("127.0.0.1")]),
            Err("loopback")
        );
        assert_eq!(
            validate_answers(&[any("93.184.216.34"), any("10.0.0.1")]),
            Err("private")
        );
        assert_eq!(
            validate_answers(&[any("93.184.216.34"), any("169.254.169.254")]),
            Err("link-local")
        );
        // AAAA: public IPv6 plus private/loopback/link-local/mapped IPv6.
        assert_eq!(
            validate_answers(&[any("2606:4700:4700::1111"), any("::1")]),
            Err("loopback")
        );
        assert_eq!(
            validate_answers(&[any("2606:4700:4700::1111"), any("fd00::1")]),
            Err("private")
        );
        assert_eq!(
            validate_answers(&[any("2606:4700:4700::1111"), any("fe80::1")]),
            Err("link-local")
        );
        assert_eq!(
            validate_answers(&[any("2606:4700:4700::1111"), any("::ffff:10.0.0.1")]),
            Err("private")
        );
        // Public A plus private AAAA (and vice versa) -> rejected.
        assert_eq!(
            validate_answers(&[any("93.184.216.34"), any("2606:4700:4700::1111"), any("::1")]),
            Err("loopback")
        );
        assert_eq!(
            validate_answers(&[any("127.0.0.1"), any("2606:4700:4700::1111")]),
            Err("loopback")
        );
        // Public A + public AAAA -> allowed, first answer pinned.
        assert_eq!(
            validate_answers(&[any("93.184.216.34"), any("2606:4700:4700::1111")]),
            Ok(any("93.184.216.34"))
        );
        // Mixed through resolve_target: the whole resolution is refused.
        let got = resolve_target("evil.invalid", |_| {
            Ok(vec![any("93.184.216.34"), any("127.0.0.1"), any("2606:4700:4700::1111")])
        });
        assert_eq!(
            got,
            Err(ResolveError::Blocked { resolved: any("93.184.216.34"), reason: "loopback" })
        );
        let got = resolve_target("evil6.invalid", |_| {
            Ok(vec![any("93.184.216.34"), any("::ffff:169.254.169.254")])
        });
        assert_eq!(
            got,
            Err(ResolveError::Blocked { resolved: any("93.184.216.34"), reason: "link-local" })
        );
        // Empty answer sets / malformed hostnames are refused.
        assert_eq!(
            resolve_target("empty.invalid", |_| Ok(vec![])),
            Err(ResolveError::Dns("no A/AAAA records".to_string()))
        );
        assert_eq!(
            resolve_target("bad host", |_| panic!("invalid host must not resolve")),
            Err(ResolveError::InvalidHost)
        );
        assert_eq!(
            resolve_target("a/b", |_| panic!("invalid host must not resolve")),
            Err(ResolveError::InvalidHost)
        );
        assert_eq!(validate_answers(&[]), Err("no A/AAAA records"));
        assert!(pick_guarded(&[]).is_err());
    }

    /// DNS rebinding (b): the answer changes between lookups. Resolution
    /// happens exactly once (no second lookup), validation covers every
    /// answer of that lookup, and the connection is pinned to the validated
    /// IP rather than to a later answer.
    #[test]
    fn changing_dns_answers_resolved_once_and_pinned() {
        use std::cell::Cell;

        // First lookup: public. Any later lookup would return loopback. The
        // resolver must be called exactly once and pin the first answer.
        let calls = Cell::new(0usize);
        let pinned = resolve_target("rebind.invalid", |_| {
            let n = calls.get() + 1;
            calls.set(n);
            if n == 1 {
                Ok(vec![any("93.184.216.34"), any("2606:4700:4700::1111")])
            } else {
                Ok(vec![any("127.0.0.1")])
            }
        });
        assert_eq!(pinned, Ok(any("93.184.216.34")));
        assert_eq!(calls.get(), 1, "DNS must be resolved exactly once");

        // First lookup: public + private (a rebinding-style mixed answer).
        // The second lookup would look clean; the first must still reject,
        // and no second lookup may happen.
        let calls = Cell::new(0usize);
        let got = resolve_target("rebind2.invalid", |_| {
            let n = calls.get() + 1;
            calls.set(n);
            if n == 1 {
                Ok(vec![any("93.184.216.34"), any("::1")])
            } else {
                Ok(vec![any("93.184.216.34")])
            }
        });
        assert_eq!(
            got,
            Err(ResolveError::Blocked { resolved: any("93.184.216.34"), reason: "loopback" })
        );
        assert_eq!(calls.get(), 1, "rejected resolution must not retry/resolve");

        // First lookup: only stand-in/private answer that changes on every
        // call; only one call is observed and its verdict is final.
        let calls = Cell::new(0usize);
        let got = resolve_target("rebind3.invalid", |_| {
            let n = calls.get() + 1;
            calls.set(n);
            match n {
                1 => Ok(vec![any("169.254.169.254")]),
                2 => Ok(vec![any("93.184.216.34")]),
                _ => Ok(vec![any("10.0.0.1")]),
            }
        });
        assert_eq!(
            got,
            Err(ResolveError::Blocked { resolved: any("169.254.169.254"), reason: "link-local" })
        );
        assert_eq!(calls.get(), 1);

        // Literal IP targets never invoke the resolver at all.
        assert_eq!(
            resolve_target("1.1.1.1", |_| panic!("literal must not resolve")),
            Ok(any("1.1.1.1"))
        );
        assert_eq!(
            resolve_target("127.0.0.1", |_| panic!("literal must not resolve")),
            Err(ResolveError::Blocked { resolved: any("127.0.0.1"), reason: "loopback" })
        );
    }
}

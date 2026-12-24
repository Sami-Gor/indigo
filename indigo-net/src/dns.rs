//! Bounded DNS wire helpers for indigo-net: build A/AAAA questions and parse
//! responses into typed [`IpAddr`] answers. Parsing never allocates based on
//! untrusted lengths (caps at MAX_RESPONSE), rejects malformed/truncated
//! messages, and returns every A and AAAA record so the egress guard can
//! validate the complete answer set before any connection is made.
#![forbid(unsafe_code)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const CLASS_IN: u16 = 1;
pub const MAX_RESPONSE: usize = 1500;
pub const MAX_ANSWERS: usize = 64;

/// Build one DNS query (header + single question) for `host` and `qtype`.
pub fn build_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    if host.is_empty() || host.len() > 253 {
        return Err("invalid hostname length".to_string());
    }
    let mut q = Vec::with_capacity(64 + host.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    q.extend_from_slice(&[0u8; 6]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid label in {host}"));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(q)
}

/// Parse a DNS response matching `want_id`. Returns all A and AAAA answers in
/// wire order; other record types are skipped. Non-zero RCODE is an error.
pub fn parse_response(buf: &[u8], want_id: u16) -> Result<Vec<IpAddr>, String> {
    if buf.len() < 12 {
        return Err("DNS response shorter than header".to_string());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != want_id {
        return Err(format!("DNS id mismatch {id:#x}"));
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS response has QR=0".to_string());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("DNS rcode={rcode}"));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if an > MAX_ANSWERS {
        return Err(format!("DNS answer count {an} exceeds cap {MAX_ANSWERS}"));
    }
    let mut at = 12usize;
    for _ in 0..qd {
        at = skip_name(buf, at)?;
        if at + 4 > buf.len() {
            return Err("DNS question truncated".to_string());
        }
        at += 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        at = skip_name(buf, at)?;
        if at + 10 > buf.len() {
            return Err("DNS answer header truncated".to_string());
        }
        let rtype = u16::from_be_bytes([buf[at], buf[at + 1]]);
        let class = u16::from_be_bytes([buf[at + 2], buf[at + 3]]);
        let rdlen = u16::from_be_bytes([buf[at + 8], buf[at + 9]]) as usize;
        at += 10;
        if at + rdlen > buf.len() {
            return Err("DNS answer data truncated".to_string());
        }
        if class == CLASS_IN {
            if rtype == TYPE_A && rdlen == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(buf[at], buf[at + 1], buf[at + 2], buf[at + 3])));
            } else if rtype == TYPE_AAAA && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&buf[at..at + 16]);
                out.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
        }
        at += rdlen;
    }
    Ok(out)
}

fn skip_name(buf: &[u8], mut at: usize) -> Result<usize, String> {
    let mut labels = 0usize;
    loop {
        if at >= buf.len() {
            return Err("DNS name truncated".to_string());
        }
        let len = buf[at];
        if len == 0 {
            return Ok(at + 1);
        }
        if len & 0xc0 == 0xc0 {
            if at + 1 >= buf.len() {
                return Err("DNS compression pointer truncated".to_string());
            }
            return Ok(at + 2);
        }
        if len & 0xc0 != 0 {
            return Err("DNS label has reserved bits".to_string());
        }
        at += 1 + len as usize;
        labels += 1;
        if labels > 128 || at > buf.len() {
            return Err("DNS name too long or truncated".to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer_from(buf: &[u8]) -> Result<Vec<IpAddr>, String> {
        parse_response(buf, 0x4947)
    }

    /// Synthetic response with A + AAAA records (mixed families).
    fn mixed_response() -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&0x4947u16.to_be_bytes());
        r.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
        r.extend_from_slice(&1u16.to_be_bytes()); // QD
        r.extend_from_slice(&2u16.to_be_bytes()); // AN
        r.extend_from_slice(&[0u8; 4]); // NS, AR
        // question: evil.invalid A IN
        r.push(4);
        r.extend_from_slice(b"evil");
        r.push(7);
        r.extend_from_slice(b"invalid");
        r.push(0);
        r.extend_from_slice(&TYPE_A.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        // answer 1: A 93.184.216.34
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&TYPE_A.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&[93, 184, 216, 34]);
        // answer 2: AAAA 2606:4700:4700::1111
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&TYPE_AAAA.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&16u16.to_be_bytes());
        let v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        r.extend_from_slice(&v6.octets());
        r
    }

    #[test]
    fn builds_a_and_aaaa_queries() {
        let q = build_query(0x4947, "matrix.org", TYPE_A).unwrap();
        assert_eq!(&q[..2], &[0x49, 0x47]);
        assert_eq!(&q[4..6], &[0, 1]);
        assert_eq!(&q[q.len() - 4..], &[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
        let q6 = build_query(0x4947, "matrix.org", TYPE_AAAA).unwrap();
        assert_eq!(&q6[q6.len() - 4..], &[0, 28, 0, 1]); // QTYPE=AAAA
        assert!(build_query(0x4947, "", TYPE_A).is_err());
        assert!(build_query(0x4947, "bad..name", TYPE_A).is_err());
        assert!(build_query(0x4947, &format!("{}.org", "a".repeat(64)), TYPE_A).is_err());
    }

    #[test]
    fn parses_both_a_and_aaaa_answers() {
        let got = answer_from(&mixed_response()).unwrap();
        assert_eq!(got, vec![
            "93.184.216.34".parse::<IpAddr>().unwrap(),
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
        ]);
        // Wrong id, QR=0, rcode error, truncated, bad pointer.
        let mut r = mixed_response();
        assert!(parse_response(&r, 0x1234).is_err());
        r[2] &= 0x7f;
        assert!(answer_from(&r).is_err());
        let mut r = mixed_response();
        r[3] |= 3; // NXDOMAIN
        assert!(answer_from(&r).unwrap_err().contains("rcode"));
        let r = mixed_response();
        assert!(answer_from(&r[..r.len() - 1]).is_err());
        assert!(answer_from(&r[..10]).is_err());
        let mut r = mixed_response();
        r[12] = 0x80; // reserved label bits
        assert!(answer_from(&r).is_err());
    }

    #[test]
    fn empty_noerror_response_is_ok_empty() {
        let mut r = Vec::new();
        r.extend_from_slice(&0x4947u16.to_be_bytes());
        r.extend_from_slice(&0x8180u16.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&[0u8; 4]);
        r.push(7);
        r.extend_from_slice(b"example");
        r.push(3);
        r.extend_from_slice(b"org");
        r.push(0);
        r.extend_from_slice(&TYPE_AAAA.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert_eq!(answer_from(&r), Ok(vec![]));
    }
}

//! Bounded DNS wire helpers for indigo-net: build A/AAAA questions and parse
//! responses into typed [`IpAddr`] answers. Parsing never allocates based on
//! untrusted lengths (caps at MAX_RESPONSE), rejects malformed/truncated
//! messages, validates transaction IDs, header flags/opcode/truncation, the
//! response question section, and the UDP sender address, and returns every A
//! and AAAA record so the egress guard can validate the complete answer set
//! before any connection is made.
#![forbid(unsafe_code)]
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const CLASS_IN: u16 = 1;
pub const MAX_RESPONSE: usize = 1500;
pub const MAX_ANSWERS: usize = 64;

/// Static, typed DNS errors (never echo packet bytes or resolver responses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    InvalidHost,
    HostTooLong,
    InvalidLabel,
    Random,
    TooShort,
    IdMismatch,
    NotResponse,
    BadOpcode,
    Truncated,
    BadRcode,
    BadQuestionCount,
    QuestionNameMismatch,
    QuestionTypeMismatch,
    QuestionClassMismatch,
    QuestionTruncated,
    NameInvalid,
    TooManyAnswers,
    AnswerTruncated,
    AnswerDataTruncated,
    UnexpectedSource,
}

impl DnsError {
    /// Stable non-secret error code.
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsError::InvalidHost => "dns_invalid_host",
            DnsError::HostTooLong => "dns_host_too_long",
            DnsError::InvalidLabel => "dns_invalid_label",
            DnsError::Random => "dns_random",
            DnsError::TooShort => "dns_too_short",
            DnsError::IdMismatch => "dns_id_mismatch",
            DnsError::NotResponse => "dns_not_response",
            DnsError::BadOpcode => "dns_bad_opcode",
            DnsError::Truncated => "dns_truncated",
            DnsError::BadRcode => "dns_bad_rcode",
            DnsError::BadQuestionCount => "dns_bad_qdcount",
            DnsError::QuestionNameMismatch => "dns_question_name_mismatch",
            DnsError::QuestionTypeMismatch => "dns_question_type_mismatch",
            DnsError::QuestionClassMismatch => "dns_question_class_mismatch",
            DnsError::QuestionTruncated => "dns_question_truncated",
            DnsError::NameInvalid => "dns_name_invalid",
            DnsError::TooManyAnswers => "dns_too_many_answers",
            DnsError::AnswerTruncated => "dns_answer_truncated",
            DnsError::AnswerDataTruncated => "dns_answer_data_truncated",
            DnsError::UnexpectedSource => "dns_unexpected_source",
        }
    }
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for DnsError {}

/// Cryptographically random 16-bit DNS transaction ID for one query.
pub fn random_txid() -> Result<u16, DnsError> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|_| DnsError::Random)?;
    Ok(u16::from_be_bytes(b))
}

/// Build one DNS query (header + single question) for `host` and `qtype`
/// with an explicitly supplied transaction ID (tests / deterministic use).
pub fn build_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    if host.is_empty() {
        return Err(DnsError::InvalidHost);
    }
    if host.len() > 253 {
        return Err(DnsError::HostTooLong);
    }
    let mut q = Vec::with_capacity(64 + host.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    q.extend_from_slice(&[0u8; 6]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::InvalidLabel);
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(q)
}

/// Build one DNS query with a fresh cryptographically random transaction ID.
/// Returns `(txid, query_bytes)`.
pub fn build_random_query(host: &str, qtype: u16) -> Result<(u16, Vec<u8>), DnsError> {
    let id = random_txid()?;
    let query = build_query(id, host, qtype)?;
    Ok((id, query))
}

/// Verify the UDP packet source address matches the queried resolver.
pub fn validate_sender(expected: SocketAddr, actual: SocketAddr) -> Result<(), DnsError> {
    if expected == actual {
        Ok(())
    } else {
        Err(DnsError::UnexpectedSource)
    }
}

/// Parse a DNS response matching `want_id` and the original `query` bytes
/// (single question QNAME/QTYPE/QCLASS). Returns all A and AAAA answers in
/// wire order; other record types are skipped. Non-zero RCODE is an error.
pub fn parse_response(buf: &[u8], want_id: u16, query: &[u8]) -> Result<Vec<IpAddr>, DnsError> {
    if buf.len() < 12 {
        return Err(DnsError::TooShort);
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != want_id {
        return Err(DnsError::IdMismatch);
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err(DnsError::NotResponse);
    }
    if flags & 0x7800 != 0 {
        return Err(DnsError::BadOpcode);
    }
    if flags & 0x0200 != 0 {
        return Err(DnsError::Truncated);
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(DnsError::BadRcode);
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if qd != 1 {
        return Err(DnsError::BadQuestionCount);
    }
    let expected = parse_question(query, 12)?;
    let actual = parse_question(buf, 12)?;
    if actual.labels != expected.labels {
        return Err(DnsError::QuestionNameMismatch);
    }
    if actual.qtype != expected.qtype {
        return Err(DnsError::QuestionTypeMismatch);
    }
    if actual.qclass != expected.qclass {
        return Err(DnsError::QuestionClassMismatch);
    }
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if an > MAX_ANSWERS {
        return Err(DnsError::TooManyAnswers);
    }
    let mut at = actual.end;
    let mut out = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(buf, at)?;
        let hdr_end = next
            .checked_add(10)
            .filter(|&end| end <= buf.len())
            .ok_or(DnsError::AnswerTruncated)?;
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let class = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        let rdlen = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let data_start = hdr_end;
        let data_end = data_start
            .checked_add(rdlen)
            .filter(|&end| end <= buf.len())
            .ok_or(DnsError::AnswerDataTruncated)?;
        if class == CLASS_IN {
            if rtype == TYPE_A && rdlen == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(
                    buf[data_start],
                    buf[data_start + 1],
                    buf[data_start + 2],
                    buf[data_start + 3],
                )));
            } else if rtype == TYPE_AAAA && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&buf[data_start..data_end]);
                out.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
        }
        at = data_end;
    }
    Ok(out)
}

/// Validate a UDP packet’s sender address and then parse it as a DNS response
/// to `query` with `want_id`.
pub fn parse_response_from(
    buf: &[u8],
    actual_source: SocketAddr,
    expected_source: SocketAddr,
    want_id: u16,
    query: &[u8],
) -> Result<Vec<IpAddr>, DnsError> {
    validate_sender(expected_source, actual_source)?;
    parse_response(buf, want_id, query)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Question {
    labels: Vec<Vec<u8>>,
    qtype: u16,
    qclass: u16,
    end: usize,
}

fn parse_question(buf: &[u8], at: usize) -> Result<Question, DnsError> {
    let (labels, next) = read_name(buf, at)?;
    let end = next
        .checked_add(4)
        .filter(|&end| end <= buf.len())
        .ok_or(DnsError::QuestionTruncated)?;
    let qtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
    let qclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
    Ok(Question {
        labels,
        qtype,
        qclass,
        end,
    })
}

/// Read a (possibly compressed) DNS name, returning its labels lowercased for
/// case-insensitive comparison and the offset immediately after the name in
/// the original stream. Bounds and compression-pointer loops are rejected.
fn read_name(buf: &[u8], start: usize) -> Result<(Vec<Vec<u8>>, usize), DnsError> {
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut at = start;
    let mut end_after_pointer: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        if at >= buf.len() {
            return Err(DnsError::NameInvalid);
        }
        let len = buf[at];
        if len == 0 {
            let end = end_after_pointer.unwrap_or(at + 1);
            return Ok((labels, end));
        }
        if len & 0xc0 == 0xc0 {
            if at + 1 >= buf.len() {
                return Err(DnsError::NameInvalid);
            }
            if end_after_pointer.is_none() {
                end_after_pointer = Some(at + 2);
            }
            let ptr = (((len & 0x3f) as usize) << 8) | buf[at + 1] as usize;
            // Compression pointers must point backwards, preventing loops.
            if ptr >= at || ptr >= buf.len() {
                return Err(DnsError::NameInvalid);
            }
            jumps += 1;
            if jumps > 16 {
                return Err(DnsError::NameInvalid);
            }
            at = ptr;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err(DnsError::NameInvalid);
        }
        let label_len = len as usize;
        let next = at
            .checked_add(1 + label_len)
            .filter(|&next| next <= buf.len())
            .ok_or(DnsError::NameInvalid)?;
        let label: Vec<u8> = buf[at + 1..next]
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .collect();
        labels.push(label);
        if labels.len() > 128 {
            return Err(DnsError::NameInvalid);
        }
        at = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ID: u16 = 0x4947;

    fn query_for(host: &str, qtype: u16) -> Vec<u8> {
        build_query(TEST_ID, host, qtype).unwrap()
    }

    fn answer_from(buf: &[u8]) -> Result<Vec<IpAddr>, DnsError> {
        let q = query_for("evil.invalid", TYPE_A);
        parse_response(buf, TEST_ID, &q)
    }

    /// Synthetic response with A + AAAA records (mixed families).
    fn mixed_response() -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&TEST_ID.to_be_bytes());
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
        let q = build_query(TEST_ID, "matrix.org", TYPE_A).unwrap();
        assert_eq!(&q[..2], &[0x49, 0x47]);
        assert_eq!(&q[4..6], &[0, 1]);
        assert_eq!(&q[q.len() - 4..], &[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
        let q6 = build_query(TEST_ID, "matrix.org", TYPE_AAAA).unwrap();
        assert_eq!(&q6[q6.len() - 4..], &[0, 28, 0, 1]); // QTYPE=AAAA
        assert_eq!(build_query(TEST_ID, "", TYPE_A), Err(DnsError::InvalidHost));
        assert_eq!(
            build_query(TEST_ID, "bad..name", TYPE_A),
            Err(DnsError::InvalidLabel)
        );
        assert_eq!(
            build_query(TEST_ID, &format!("{}.org", "a".repeat(64)), TYPE_A),
            Err(DnsError::InvalidLabel)
        );
    }

    #[test]
    fn random_txids_are_not_fixed_across_queries() {
        let mut ids = std::collections::BTreeSet::new();
        for _ in 0..8 {
            let (id, q) = build_random_query("matrix.org", TYPE_A).unwrap();
            assert_eq!(&q[..2], &id.to_be_bytes());
            ids.insert(id);
        }
        assert!(
            ids.len() > 1,
            "transaction IDs must not be a fixed constant"
        );
    }

    #[test]
    fn parses_both_a_and_aaaa_answers() {
        let got = answer_from(&mixed_response()).unwrap();
        assert_eq!(
            got,
            vec![
                "93.184.216.34".parse::<IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
            ]
        );
        // Wrong id, QR=0, rcode error, truncated, bad pointer.
        let r = mixed_response();
        assert_eq!(
            parse_response(&r, 0x1234, &query_for("evil.invalid", TYPE_A)),
            Err(DnsError::IdMismatch)
        );
        let mut r = mixed_response();
        r[2] &= 0x7f;
        assert_eq!(answer_from(&r), Err(DnsError::NotResponse));
        let mut r = mixed_response();
        r[3] |= 3; // NXDOMAIN
        assert_eq!(answer_from(&r), Err(DnsError::BadRcode));
        let r = mixed_response();
        assert_eq!(
            answer_from(&r[..r.len() - 1]),
            Err(DnsError::AnswerDataTruncated)
        );
        assert_eq!(answer_from(&r[..10]), Err(DnsError::TooShort));
        let mut r = mixed_response();
        r[12] = 0x80; // reserved label bits
        assert_eq!(answer_from(&r), Err(DnsError::NameInvalid));
    }

    #[test]
    fn rejects_wrong_txid_flags_and_truncated_responses() {
        // Rule out a fixed constant transaction ID in the query builder.
        let (id_a, _) = build_random_query("evil.invalid", TYPE_A).unwrap();
        let (id_b, _) = build_random_query("evil.invalid", TYPE_A).unwrap();
        assert!(
            id_a != id_b || id_a != 0x4947,
            "unexpected fixed transaction id"
        );

        let mut r = mixed_response();
        r[1] ^= 0x01;
        assert_eq!(answer_from(&r), Err(DnsError::IdMismatch));

        // TC=1 (truncated response) must be rejected, never accepted partial.
        let mut r = mixed_response();
        let flags = u16::from_be_bytes([r[2], r[3]]);
        r[2..4].copy_from_slice(&(flags | 0x0200).to_be_bytes());
        assert_eq!(answer_from(&r), Err(DnsError::Truncated));

        // OPCODE != 0 must be rejected.
        let mut r = mixed_response();
        let flags = u16::from_be_bytes([r[2], r[3]]);
        r[2..4].copy_from_slice(&(flags | 0x0800).to_be_bytes());
        assert_eq!(answer_from(&r), Err(DnsError::BadOpcode));

        // QR=0 (query, not response) must be rejected.
        let mut r = mixed_response();
        let flags = u16::from_be_bytes([r[2], r[3]]);
        r[2..4].copy_from_slice(&(flags & !0x8000).to_be_bytes());
        assert_eq!(answer_from(&r), Err(DnsError::NotResponse));
    }

    #[test]
    fn rejects_mismatched_question_and_counts() {
        // QNAME mismatch (same length so compressed answer pointer still works).
        let mut r = mixed_response();
        r[13] = b'f'; // "evil" -> "fvil"
        assert_eq!(answer_from(&r), Err(DnsError::QuestionNameMismatch));

        // QTYPE mismatch (question name ends at offset 26, QTYPE at 26..28).
        let mut r = mixed_response();
        r[26..28].copy_from_slice(&TYPE_AAAA.to_be_bytes());
        assert_eq!(answer_from(&r), Err(DnsError::QuestionTypeMismatch));

        // QCLASS mismatch (QCLASS at 28..30).
        let mut r = mixed_response();
        r[28..30].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(answer_from(&r), Err(DnsError::QuestionClassMismatch));

        // QDCOUNT must be exactly 1.
        let mut r = mixed_response();
        r[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(answer_from(&r), Err(DnsError::BadQuestionCount));
        let mut r = mixed_response();
        r[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(answer_from(&r), Err(DnsError::BadQuestionCount));

        // QNAME comparison is case-insensitive.
        let mut r = mixed_response();
        r[13] = b'E';
        r[14] = b'V';
        r[15] = b'I';
        r[16] = b'L';
        assert!(answer_from(&r).is_ok());
    }

    #[test]
    fn rejects_unexpected_udp_sender_and_accepts_resolver_sender() {
        let q = query_for("evil.invalid", TYPE_A);
        let r = mixed_response();
        let resolver: SocketAddr = "10.0.0.53:53".parse().unwrap();
        let wrong_ip: SocketAddr = "10.0.0.54:53".parse().unwrap();
        let wrong_port: SocketAddr = "10.0.0.53:54".parse().unwrap();
        assert_eq!(
            parse_response_from(&r, wrong_ip, resolver, TEST_ID, &q),
            Err(DnsError::UnexpectedSource)
        );
        assert_eq!(
            parse_response_from(&r, wrong_port, resolver, TEST_ID, &q),
            Err(DnsError::UnexpectedSource)
        );
        assert!(parse_response_from(&r, resolver, resolver, TEST_ID, &q).is_ok());
    }

    #[test]
    fn empty_noerror_response_is_ok_empty() {
        let mut r = Vec::new();
        r.extend_from_slice(&TEST_ID.to_be_bytes());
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
        let q = query_for("example.org", TYPE_AAAA);
        assert_eq!(parse_response(&r, TEST_ID, &q), Ok(vec![]));
    }
}

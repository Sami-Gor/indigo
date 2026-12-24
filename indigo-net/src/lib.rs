//! Indigo net-worker (Stage 1, QEMU-only proof):
//! - the only side of the split holding `Cap::Net`;
//! - rustls TLS 1.3 with bundled roots and certificate/hostname validation;
//! - egress guard blocking private, loopback, link-local and other non-public
//!   destinations, validating EVERY A and AAAA answer once and pinning the
//!   resolved IP (DNS rebinding defence); HTTP redirects refused;
//! - explicit IPC peer allow-list (indigo-core only) and proxy path
//!   allow-list (Stage 1: /_matrix/client/versions only);
//! - bounded request/response framing over the capability-scoped IPC channel
//!   and bounded HTTP/queue caps.
//!
//! The VioletOS runtime-resolver stand-in range 198.18.0.0/15 is blocked in
//! default/release builds; only the QEMU-only Cargo feature
//! `violetos-standin` (off by default) allows it.
//!
//! Deliberately no Sliding Sync, no Matrix client logic, no UI, no SQLite,
//! and no persistent Matrix identity keys yet.
#![forbid(unsafe_code)]

pub mod dns;
pub mod egress;
pub mod framing;
pub mod http;
pub mod policy;
pub mod protocol;
pub mod testcfg;

/// Stage marker.
pub const SHELL_STAGE: &str = "stage2-net-cp3";

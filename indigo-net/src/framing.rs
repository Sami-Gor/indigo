//! Re-export of the standalone [`indigo_framing`] crate.
//!
//! The bounded framing codec now lives in the publishable `indigo-framing`
//! crate; this module preserves the existing `indigo_net::framing` API.
pub use indigo_framing::*;

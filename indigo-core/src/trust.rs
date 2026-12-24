//! Checkpoint 4: cross-signing status + device/sender trust classification.
//!
//! Trust is **explicit-only**: this module never marks anything trusted on
//! its own. It classifies what the `OlmMachine` reports about a device, and
//! an unverified device always carries a clear warning string. A device is
//! only `Verified`/`CrossSigned` when the crypto store says so (after an
//! explicit SAS confirmation or owner cross-signature), never by default.
#![forbid(unsafe_code)]
use std::fmt;

/// Trust verdict surfaced per device/sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    /// Verified explicitly (e.g. a completed SAS confirmation).
    Verified,
    /// Cross-signed by the owner's cross-signing keys.
    CrossSigned,
    /// Not verified: must be treated as untrusted (never auto-trusted).
    Unverified,
}

impl TrustLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrustLevel::Verified => "verified",
            TrustLevel::CrossSigned => "cross_signed",
            TrustLevel::Unverified => "unverified",
        }
    }
}

/// Clear warning text for unverified senders/devices (never silent).
pub const UNVERIFIED_WARNING: &str =
    "WARNING: unverified sender/device: do not trust content until you verify it explicitly (compare the SAS emoji/decimal and confirm)";

/// Cross-signing key status reported by the crypto store (own identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrossSigningSummary {
    pub has_master: bool,
    pub has_self_signing: bool,
    pub has_user_signing: bool,
}

impl CrossSigningSummary {
    pub fn complete(&self) -> bool {
        self.has_master && self.has_self_signing && self.has_user_signing
    }
}

/// Trust evaluation for one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceTrust {
    pub level: TrustLevel,
    /// Warning to display for an unverified device (None when trusted).
    pub warning: Option<&'static str>,
}

/// Pure classification of the crypto store's device flags into a trust level.
/// Explicit-only: only `verified_by_sas` (explicit SAS confirmation) yields
/// `Verified`; only `cross_signed_by_owner` yields `CrossSigned`; anything
/// else is `Unverified` with the warning.
pub fn classify_device(verified_by_sas: bool, cross_signed_by_owner: bool) -> DeviceTrust {
    if verified_by_sas {
        DeviceTrust { level: TrustLevel::Verified, warning: None }
    } else if cross_signed_by_owner {
        DeviceTrust { level: TrustLevel::CrossSigned, warning: None }
    } else {
        DeviceTrust { level: TrustLevel::Unverified, warning: Some(UNVERIFIED_WARNING) }
    }
}

impl fmt::Display for DeviceTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.warning {
            Some(w) => write!(f, "{} ({w})", self.level.as_str()),
            None => write!(f, "{}", self.level.as_str()),
        }
    }
}

/// A verification attempt's outcome summary (explicit-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// User explicitly confirmed and the MACs matched.
    Verified,
    /// Mismatch / cancellation / timeout: the device stays UNVERIFIED.
    AbortedUntrusted,
}

/// Given an attempt result, return the only trust level it may produce.
/// A failed/aborted/mismatched verification NEVER yields a trusted state.
pub fn trust_after_verification(outcome: VerificationOutcome) -> TrustLevel {
    match outcome {
        VerificationOutcome::Verified => TrustLevel::Verified,
        VerificationOutcome::AbortedUntrusted => TrustLevel::Unverified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unverified_device_is_never_silently_trusted() {
        let t = classify_device(false, false);
        assert_eq!(t.level, TrustLevel::Unverified);
        assert!(t.warning.is_some());
        assert!(t.warning.unwrap().contains("WARNING"));
        assert!(!t.level.as_str().contains("verified") || t.level.as_str() == "unverified");
        // Only explicit verification or owner cross-signing raises trust.
        assert_eq!(classify_device(true, false).level, TrustLevel::Verified);
        assert_eq!(classify_device(false, true).level, TrustLevel::CrossSigned);
        // Cross-signed but not explicitly verified is not "Verified".
        assert_ne!(classify_device(false, true).level, TrustLevel::Verified);
    }

    #[test]
    fn failed_verification_never_leaves_a_trusted_state() {
        assert_eq!(trust_after_verification(VerificationOutcome::AbortedUntrusted), TrustLevel::Unverified);
        assert_eq!(trust_after_verification(VerificationOutcome::Verified), TrustLevel::Verified);
        // An aborted verification must never surface Verified.
        assert_ne!(trust_after_verification(VerificationOutcome::AbortedUntrusted), TrustLevel::Verified);
    }

    #[test]
    fn cross_signing_summary_completeness() {
        assert!(!CrossSigningSummary::default().complete());
        let full = CrossSigningSummary { has_master: true, has_self_signing: true, has_user_signing: true };
        assert!(full.complete());
        let partial = CrossSigningSummary { has_master: true, has_self_signing: true, has_user_signing: false };
        assert!(!partial.complete());
    }
}

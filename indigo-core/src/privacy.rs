//! Stage 3 privacy defaults.
//!
//! Defaults are all OFF:
//! - automatic URL previews: disabled;
//! - read receipts: opt-in only (off by default);
//! - remote avatar fetches: disabled by default (placeholder rendering only).
//!
//! Even after an explicit opt-in, a remote fetch is authorized only when the
//! caller confirms the Stage 1 egress guard passed (private/loopback/link-local
//! blocked, DNS pinned, redirects refused, TLS 1.3). This module never logs
//! message content, room names or user IDs.
#![forbid(unsafe_code)]
use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyFeature {
    UrlPreview,
    ReadReceipts,
    RemoteAvatar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyError {
    UrlPreviewDisabled,
    ReadReceiptsDisabled,
    RemoteAvatarDisabled,
    EgressGuardRequired,
}

impl PrivacyError {
    pub fn code(self) -> &'static str {
        match self {
            PrivacyError::UrlPreviewDisabled => "E_PREVIEW_DISABLED",
            PrivacyError::ReadReceiptsDisabled => "E_RECEIPTS_DISABLED",
            PrivacyError::RemoteAvatarDisabled => "E_AVATAR_DISABLED",
            PrivacyError::EgressGuardRequired => "E_EGRESS_REQUIRED",
        }
    }
}

impl fmt::Display for PrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for PrivacyError {}

/// Persisted (encrypted settings) privacy flags. All default false.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacySettings {
    automatic_url_previews: bool,
    send_read_receipts: bool,
    fetch_remote_avatars: bool,
}

impl PrivacySettings {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn automatic_url_previews(&self) -> bool {
        self.automatic_url_previews
    }

    pub fn send_read_receipts(&self) -> bool {
        self.send_read_receipts
    }

    pub fn fetch_remote_avatars(&self) -> bool {
        self.fetch_remote_avatars
    }

    /// Explicit user opt-in only. There is no automatic enable path.
    pub fn opt_in(&mut self, feature: PrivacyFeature) {
        match feature {
            PrivacyFeature::UrlPreview => self.automatic_url_previews = true,
            PrivacyFeature::ReadReceipts => self.send_read_receipts = true,
            PrivacyFeature::RemoteAvatar => self.fetch_remote_avatars = true,
        }
    }

    pub fn opt_out(&mut self, feature: PrivacyFeature) {
        match feature {
            PrivacyFeature::UrlPreview => self.automatic_url_previews = false,
            PrivacyFeature::ReadReceipts => self.send_read_receipts = false,
            PrivacyFeature::RemoteAvatar => self.fetch_remote_avatars = false,
        }
    }

    /// Default-off read-receipt gate: only an explicit opt-in permits sending.
    pub fn read_receipt_permitted(&self) -> Result<(), PrivacyError> {
        if self.send_read_receipts {
            Ok(())
        } else {
            Err(PrivacyError::ReadReceiptsDisabled)
        }
    }

    /// Authorize a remote fetch (preview/avatar). The corresponding setting
    /// must be explicitly opted in AND the Stage 1 egress guard must have
    /// passed before any dial is attempted.
    pub fn authorize_remote_fetch(
        &self,
        feature: PrivacyFeature,
        egress_guard_passed: bool,
    ) -> Result<(), PrivacyError> {
        let enabled = match feature {
            PrivacyFeature::UrlPreview => self.automatic_url_previews,
            PrivacyFeature::RemoteAvatar => self.fetch_remote_avatars,
            PrivacyFeature::ReadReceipts => self.send_read_receipts,
        };
        if !enabled {
            return Err(match feature {
                PrivacyFeature::UrlPreview => PrivacyError::UrlPreviewDisabled,
                PrivacyFeature::RemoteAvatar => PrivacyError::RemoteAvatarDisabled,
                PrivacyFeature::ReadReceipts => PrivacyError::ReadReceiptsDisabled,
            });
        }
        if !egress_guard_passed {
            return Err(PrivacyError::EgressGuardRequired);
        }
        Ok(())
    }
}

/// Safe metrics/log summary: aggregate counts only; no content, room names,
/// user IDs or txn IDs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrivacyMetrics {
    pub preview_fetches_authorized: u64,
    pub preview_fetches_denied: u64,
    pub receipt_attempts_denied: u64,
    pub avatar_fetches_denied: u64,
}

impl PrivacyMetrics {
    pub fn record_fetch(&mut self, feature: PrivacyFeature, result: Result<(), PrivacyError>) {
        match (feature, result) {
            (PrivacyFeature::UrlPreview, Ok(())) => {
                self.preview_fetches_authorized = self.preview_fetches_authorized.saturating_add(1);
            }
            (PrivacyFeature::UrlPreview, Err(_)) => {
                self.preview_fetches_denied = self.preview_fetches_denied.saturating_add(1);
            }
            (PrivacyFeature::ReadReceipts, Err(_)) => {
                self.receipt_attempts_denied = self.receipt_attempts_denied.saturating_add(1);
            }
            (PrivacyFeature::RemoteAvatar, Err(_)) => {
                self.avatar_fetches_denied = self.avatar_fetches_denied.saturating_add(1);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_all_off() {
        let s = PrivacySettings::new();
        assert!(!s.automatic_url_previews());
        assert!(!s.send_read_receipts());
        assert!(!s.fetch_remote_avatars());
        assert_eq!(s, PrivacySettings::default());
        assert_eq!(s.read_receipt_permitted(), Err(PrivacyError::ReadReceiptsDisabled));
        for feature in [PrivacyFeature::UrlPreview, PrivacyFeature::RemoteAvatar] {
            assert!(matches!(
                s.authorize_remote_fetch(feature, true),
                Err(PrivacyError::UrlPreviewDisabled) | Err(PrivacyError::RemoteAvatarDisabled)
            ));
        }
    }

    #[test]
    fn previews_and_avatars_require_opt_in_and_egress_guard() {
        let mut s = PrivacySettings::new();
        s.opt_in(PrivacyFeature::UrlPreview);
        assert!(s.automatic_url_previews());
        assert_eq!(
            s.authorize_remote_fetch(PrivacyFeature::UrlPreview, false),
            Err(PrivacyError::EgressGuardRequired)
        );
        assert_eq!(s.authorize_remote_fetch(PrivacyFeature::UrlPreview, true), Ok(()));
        s.opt_out(PrivacyFeature::UrlPreview);
        assert_eq!(
            s.authorize_remote_fetch(PrivacyFeature::UrlPreview, true),
            Err(PrivacyError::UrlPreviewDisabled)
        );

        s.opt_in(PrivacyFeature::RemoteAvatar);
        assert!(s.fetch_remote_avatars());
        assert_eq!(
            s.authorize_remote_fetch(PrivacyFeature::RemoteAvatar, false),
            Err(PrivacyError::EgressGuardRequired)
        );
        assert_eq!(s.authorize_remote_fetch(PrivacyFeature::RemoteAvatar, true), Ok(()));
        // Read receipts are not a remote fetch path.
        assert_eq!(
            s.authorize_remote_fetch(PrivacyFeature::ReadReceipts, true),
            Err(PrivacyError::ReadReceiptsDisabled)
        );
    }

    #[test]
    fn read_receipts_are_explicit_opt_in_only() {
        let mut s = PrivacySettings::new();
        assert_eq!(s.read_receipt_permitted(), Err(PrivacyError::ReadReceiptsDisabled));
        s.opt_in(PrivacyFeature::ReadReceipts);
        assert_eq!(s.read_receipt_permitted(), Ok(()));
        s.opt_out(PrivacyFeature::ReadReceipts);
        assert_eq!(s.read_receipt_permitted(), Err(PrivacyError::ReadReceiptsDisabled));
    }

    #[test]
    fn defaults_roundtrip_serialization_and_metrics_are_aggregate() {
        let s = PrivacySettings::default();
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("false"));
        let back: PrivacySettings = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
        let mut m = PrivacyMetrics::default();
        m.record_fetch(PrivacyFeature::UrlPreview, Err(PrivacyError::UrlPreviewDisabled));
        m.record_fetch(PrivacyFeature::RemoteAvatar, Err(PrivacyError::RemoteAvatarDisabled));
        m.record_fetch(PrivacyFeature::ReadReceipts, Err(PrivacyError::ReadReceiptsDisabled));
        assert_eq!(m.preview_fetches_denied, 1);
        assert_eq!(m.avatar_fetches_denied, 1);
        assert_eq!(m.receipt_attempts_denied, 1);
        let dbg = format!("{m:?}");
        assert!(!dbg.contains("room") && !dbg.contains("@"));
    }
}

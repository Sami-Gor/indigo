//! Indigo crypto-core (Stage 2, Checkpoints 1-2, QEMU-only proof):
//! - zero network capability (`Cap::Net` absent from the manifest);
//! - zeroization of secret response buffers and secret strings;
//! - bounded request/response framing over the capability-scoped IPC channel
//!   (Stage 1 v1 kept for the Stage 1 proof; Stage 2 v3 protocol framing);
//! - `OlmMachine` wrapper (in-memory and encrypted SQLite persistent store);
//! - encrypted session record (`StoreCipher`), single-instance guard with
//!   stale-lock rules, strict bearer-token validation (empty token fails hard).
//!
//! No login/sync/network in Checkpoint 2, no UI implementation yet.
#![forbid(unsafe_code)]

pub mod auth;
pub mod backoff;
pub mod framing;
pub mod guard;
pub mod idempotency;
pub mod ipc_http;
pub mod login;
pub mod machine;
pub mod outbox;
pub mod privacy;
pub mod protocol;
pub mod sas;
pub mod secret;
pub mod store;
pub mod sync;
pub mod transcript;
pub mod trust;
pub mod ui_ipc;
pub mod view;

/// Stage marker.
pub const SHELL_STAGE: &str = "stage2-core-cp3";

#[cfg(test)]
mod manifest_tests {
    /// The boot-image manifest is embedded at compile time so a change that
    /// grants a capability or serve: entry fails `cargo test` immediately.
    const CORE_MANIFEST: &str = include_str!("../../stage1-apps/indigo-core/manifest.txt");

    fn entries() -> Vec<(String, Vec<String>)> {
        CORE_MANIFEST
            .lines()
            .filter_map(|raw| {
                let line = raw.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    return None;
                }
                let (key, rest) = line
                    .split_once(':')
                    .unwrap_or_else(|| panic!("manifest line lacks 'key: value': {line:?}"));
                let words = rest.split_whitespace().map(str::to_string).collect();
                Some((key.trim().to_string(), words))
            })
            .collect()
    }

    #[test]
    fn manifest_has_no_net_capability_and_no_serve_grant() {
        let entries = entries();
        // No caps: net (indeed no caps: grant at all for the crypto-core).
        for (key, words) in &entries {
            if key == "caps" {
                assert!(
                    !words.iter().any(|w| w == "net"),
                    "indigo-core must not request caps: net"
                );
                panic!(
                    "indigo-core manifest must not request any capability, found caps: {words:?}"
                );
            }
            assert_ne!(key, "serve", "indigo-core must not hold a serve: grant");
        }
        assert!(!CORE_MANIFEST.contains("caps: net"));
        assert!(!CORE_MANIFEST.lines().any(|l| {
            let l = l.split('#').next().unwrap_or("").trim();
            l.starts_with("serve:") || l == "serve"
        }));
        // The only manifest grant is the mutual IPC connect to indigo-net.
        let ipc: Vec<&(String, Vec<String>)> = entries.iter().filter(|(k, _)| k == "ipc").collect();
        assert_eq!(ipc.len(), 1, "expected exactly one ipc: grant");
        assert_eq!(
            ipc[0].1,
            vec!["connect".to_string(), "indigo-net".to_string()]
        );
    }

    #[test]
    fn live_ui_manifest_grants_only_the_ui_and_net_ipc_peers() {
        const LIVE_CORE: &str = include_str!("../../stage3-live-apps/indigo-core/manifest.txt");
        const LIVE_UI: &str = include_str!("../../stage3-live-apps/indigo-ui/manifest.txt");
        let parse = |text: &str| -> Vec<(String, Vec<String>)> {
            text.lines()
                .filter_map(|raw| {
                    let line = raw.split('#').next().unwrap_or("").trim();
                    if line.is_empty() {
                        return None;
                    }
                    let (key, rest) = line.split_once(':').expect("manifest key: value");
                    Some((
                        key.trim().to_string(),
                        rest.split_whitespace().map(str::to_string).collect(),
                    ))
                })
                .collect()
        };
        let core = parse(LIVE_CORE);
        assert!(!LIVE_CORE.contains("caps: net"));
        assert!(!core.iter().any(|(k, _)| k == "caps" || k == "serve"));
        let core_ipc: Vec<&Vec<String>> = core
            .iter()
            .filter(|(k, _)| k == "ipc")
            .map(|(_, w)| w)
            .collect();
        assert_eq!(
            core_ipc,
            vec![
                &vec!["connect".to_string(), "indigo-net".to_string()],
                &vec!["accept".to_string(), "indigo-ui".to_string()]
            ]
        );
        let ui = parse(LIVE_UI);
        for (key, words) in &ui {
            if key == "caps" {
                assert!(words.is_empty(), "live indigo-ui must request no caps");
            }
            assert_ne!(key, "serve");
        }
        let ui_ipc: Vec<&Vec<String>> = ui
            .iter()
            .filter(|(k, _)| k == "ipc")
            .map(|(_, w)| w)
            .collect();
        assert_eq!(
            ui_ipc,
            vec![&vec!["connect".to_string(), "indigo-core".to_string()]]
        );
    }
}

//! Capability boundary for `indigo-ui`: no network capability, no `/data`
//! access, no key or token path. The UI only receives sanitized ViewModels
//! and emits typed commands over the capability-scoped core IPC channel.

use std::fs;
use std::path::{Path, PathBuf};

fn manifest_entries() -> Vec<(String, Vec<String>)> {
    include_str!("../../stage3-apps/indigo-ui/manifest.txt")
        .lines()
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
}

fn strip_comments(source: &str) -> String {
    // Remove // line comments and /* block */ comments (the crate has no
    // nested block comments). Keep code and string literals.
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        if in_string {
            out.push(bytes[i] as char);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn src_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            src_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn manifest_has_no_network_data_or_key_capability() {
    let entries = manifest_entries();
    for (key, words) in &entries {
        if key == "caps" {
            assert!(
                words.is_empty(),
                "indigo-ui must request no capability, found caps: {words:?}"
            );
        }
        assert_ne!(key, "serve", "indigo-ui must not hold a serve: grant");
        for word in words {
            assert!(
                !matches!(word.as_str(), "net" | "data" | "keys" | "tokens"),
                "indigo-ui manifest grants {key}: {word}"
            );
        }
    }
    let ipc: Vec<&(String, Vec<String>)> = entries.iter().filter(|(k, _)| k == "ipc").collect();
    assert_eq!(ipc.len(), 1, "indigo-ui has exactly one IPC grant");
    assert_eq!(
        ipc[0].1,
        vec!["connect".to_string(), "indigo-core".to_string()]
    );
    let manifest = include_str!("../../stage3-apps/indigo-ui/manifest.txt");
    assert!(!manifest.contains("caps: net"));
    assert!(!manifest.contains("serve:"));
    assert!(!manifest.contains("ipc: accept"));
}

#[test]
fn cargo_dependencies_hold_no_core_crypto_or_network_crates() {
    let cargo = include_str!("../Cargo.toml");
    let mut in_deps = false;
    let mut deps = Vec::new();
    for line in cargo.lines().map(str::trim) {
        if line.starts_with('[') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if !in_deps || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = line.split_once('=') {
            deps.push(name.trim().to_string());
        }
    }
    // Only the shared leaf view-model crate, libc for the display/input ABI,
    // and the workspace-pinned zeroize crate for Zeroizing command buffers.
    assert_eq!(
        deps,
        vec![
            "indigo-view-model".to_string(),
            "libc".to_string(),
            "zeroize".to_string()
        ]
    );
    for forbidden in [
        "indigo-core",
        "matrix-sdk-crypto",
        "matrix-sdk-sqlite",
        "rustls",
        "reqwest",
        "hyper",
        "tokio",
    ] {
        assert!(
            !cargo.contains(forbidden),
            "indigo-ui must not depend on {forbidden}"
        );
    }
}

#[test]
fn source_has_no_network_data_or_key_access_paths() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    src_files(&root.join("src"), &mut files);
    assert!(!files.is_empty());
    let mut code_all = String::new();
    for path in files {
        let raw = fs::read_to_string(&path).unwrap();
        let code = strip_comments(&raw);
        for forbidden in [
            "std::net",
            "TcpStream",
            "UdpSocket",
            "TcpListener",
            "SocketAddr",
            "getaddrinfo",
            "libc::socket",
            "libc::connect",
            "matrix_sdk",
            "matrix-sdk",
            "OlmMachine",
            "AccessToken",
            "SecretString",
            "rustls",
            "webpki",
            "tokio::net",
            "/data/",
            "/data\"",
        ] {
            assert!(
                !code.contains(forbidden),
                "{} contains forbidden capability path {forbidden}",
                path.display()
            );
        }
        for line in code.lines() {
            if line.contains("\"/") {
                let allowed = [
                    "\"/dev/violet/screen\"",
                    "\"/dev/violet/events\"",
                    "\"/dev/violet/sys\"",
                    "\"/dev/violet/ipc/connect/indigo-core\"",
                ];
                assert!(
                    allowed
                        .iter()
                        .any(|path_literal| line.contains(path_literal)),
                    "{} has an unexpected absolute path literal: {line}",
                    path.display()
                );
            }
        }
        code_all.push_str(&code);
        code_all.push('\n');
    }
    // The live IPC client exists and uses the capability-scoped core path,
    // not a network socket or /data path.
    assert!(code_all.contains("/dev/violet/ipc/connect/indigo-core"));
    assert!(!code_all.contains("/data"));
}

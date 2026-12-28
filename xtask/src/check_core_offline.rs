//! `cargo xtask check-core-offline`: prove indigo-core cannot open a network
//! socket, ported from `tools/check_core_offline.sh`.
//!
//! Dependency layer: `cargo tree -p indigo-core --edges normal` must not pull
//! in a forbidden network crate, and tokio must not have its `net` feature
//! enabled. Source layer: library files are scanned with zero exceptions; the
//! binary `indigo-core/src/bin/indigo-core.rs` allows exactly the five pinned
//! fail-closed denial-probe blocks (and their probe imports) and nothing else.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const USAGE: &str = "usage: cargo xtask check-core-offline";

const FORBIDDEN_DEP_BASES: [&str; 9] = [
    "reqwest",
    "hyper",
    "curl",
    "ureq",
    "socket2",
    "mio",
    "quinn",
    "hickory",
    "trust-dns",
];

const TOKIO_TUNGSTENITE_BASE: &str = "tokio-tungstenite";

const FORBIDDEN_PATTERNS: [&str; 10] = [
    "std::net::",
    "TcpStream",
    "UdpSocket",
    "TcpListener",
    "SocketAddr",
    "getaddrinfo",
    "libc::socket",
    "connect(",
    "connect_timeout",
    "::connect",
];

const PIN_BLOCK_START: &str = "        let tcp_errno = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 443)), Duration::from_millis(200)) {";
const PIN_BLOCK_END: &str = "            \"indigo-core: network_denied=true tcp_errno={tcp_errno} udp_errno={udp_errno} tcp6_errno={tcp6_errno} udp6_errno={udp6_errno} expected=EACCES\"";
const PIN_PROBE_IMPORT: &str =
    "    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};";
const PIN_WANT: usize = 5;

fn line_has_pattern(line: &str) -> bool {
    FORBIDDEN_PATTERNS.iter().any(|p| line.contains(p))
}

pub(crate) fn parse_dep_names(tree_out: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    for line in tree_out.lines() {
        let trimmed = line.trim_start_matches(|c: char| {
            !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        });
        let mut fields = trimmed.split_whitespace();
        if let (Some(name), Some(version)) = (fields.next(), fields.next()) {
            if version.starts_with('v')
                && version
                    .as_bytes()
                    .get(1)
                    .map(|b| b.is_ascii_digit())
                    .unwrap_or(false)
            {
                names.insert(name.to_string());
            }
        }
    }
    names.into_iter().collect()
}

fn matches_base(name: &str, base: &str) -> bool {
    if name == base {
        return true;
    }
    if let Some(rest) = name.strip_prefix(base) {
        if let Some(suffix) = rest.strip_prefix('-') {
            return !suffix.is_empty()
                && suffix.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'.'
                        || b == b'_'
                        || b == b'-'
                });
        }
    }
    false
}

pub(crate) fn forbidden_dependency_names(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|name| {
            FORBIDDEN_DEP_BASES
                .iter()
                .chain(std::iter::once(&TOKIO_TUNGSTENITE_BASE))
                .any(|base| matches_base(name, base))
        })
        .cloned()
        .collect()
}

pub(crate) fn tokio_net_feature_enabled(features_out: &str) -> bool {
    features_out.contains("tokio feature \"net\"")
}

pub(crate) fn scan_library_source(label: &str, text: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line_has_pattern(line) {
            findings.push(format!(
                "{label}:{}: forbidden network pattern: {line}",
                i + 1
            ));
        }
    }
    findings
}

pub(crate) fn scan_binary_source(label: &str, text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let starts = lines.iter().filter(|l| **l == PIN_BLOCK_START).count();
    let ends = lines.iter().filter(|l| **l == PIN_BLOCK_END).count();
    let imports = lines.iter().filter(|l| **l == PIN_PROBE_IMPORT).count();
    let mut findings = Vec::new();
    if starts != PIN_WANT {
        findings.push(format!(
            "{label}: pin error: expected {PIN_WANT} denial-probe start lines, found {starts}"
        ));
    }
    if ends != PIN_WANT {
        findings.push(format!(
            "{label}: pin error: expected {PIN_WANT} denial-probe end lines, found {ends}"
        ));
    }
    if imports != PIN_WANT {
        findings.push(format!(
            "{label}: pin error: expected {PIN_WANT} denial-probe import lines, found {imports}"
        ));
    }
    if !findings.is_empty() {
        return findings;
    }
    let mut allowed = vec![false; lines.len()];
    let mut cursor = 0usize;
    for block in 0..PIN_WANT {
        let Some(rel_start) = lines[cursor..].iter().position(|l| *l == PIN_BLOCK_START) else {
            findings.push(format!(
                "{label}: pin error: denial-probe block {} start not found",
                block + 1
            ));
            return findings;
        };
        let start = cursor + rel_start;
        let Some(rel_end) = lines[start..].iter().position(|l| *l == PIN_BLOCK_END) else {
            findings.push(format!(
                "{label}: pin error: denial-probe block {} end not found",
                block + 1
            ));
            return findings;
        };
        let end = start + rel_end;
        for slot in allowed.iter_mut().take(end + 1).skip(start) {
            *slot = true;
        }
        cursor = end + 1;
    }
    for (i, line) in lines.iter().enumerate() {
        if !line_has_pattern(line) || allowed[i] || *line == PIN_PROBE_IMPORT {
            continue;
        }
        findings.push(format!(
            "{label}:{}: forbidden network pattern: {line}",
            i + 1
        ));
    }
    findings
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Ok(md) = fs::metadata(&path) else {
            continue;
        };
        if md.is_dir() {
            collect_rs(&path, out);
        } else if md.is_file() && path.extension().map(|e| e == "rs").unwrap_or(false) {
            out.push(path);
        }
    }
}

fn rel_label(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// Scan the source layer under `root/indigo-core/src`. Returns every finding
/// in the same textual format as the shell script (`<file>:<line>: ...`).
pub(crate) fn scan_source_tree(root: &Path) -> Vec<String> {
    let src = root.join("indigo-core/src");
    let mut findings = Vec::new();
    let mut files = Vec::new();
    collect_rs(&src.join("bin"), &mut files);
    let mut lib_files = Vec::new();
    collect_rs(&src, &mut lib_files);
    let bin_prefix = src.join("bin");
    for path in lib_files {
        if path.starts_with(&bin_prefix) {
            continue;
        }
        let label = rel_label(root, &path);
        let text = String::from_utf8_lossy(&fs::read(&path).unwrap_or_default()).into_owned();
        findings.extend(scan_library_source(&label, &text));
    }

    let core_bin = src.join("bin/indigo-core.rs");
    let core_label = rel_label(root, &core_bin);
    if core_bin.is_file() {
        let text = String::from_utf8_lossy(&fs::read(&core_bin).unwrap_or_default()).into_owned();
        findings.extend(scan_binary_source(&core_label, &text));
    } else {
        findings.push(format!("{core_label}: cannot read binary source"));
    }
    files.sort();
    for path in files {
        if path == core_bin {
            continue;
        }
        let label = rel_label(root, &path);
        let text = String::from_utf8_lossy(&fs::read(&path).unwrap_or_default()).into_owned();
        findings.extend(scan_library_source(&label, &text));
    }
    findings
}

fn combined_output(out: &std::process::Output) -> String {
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.stderr.is_empty() {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    s
}

fn run_cargo_tree(root: &Path, args: &[&str], label: &str) -> Result<String, i32> {
    let out = Command::new("cargo").args(args).current_dir(root).output();
    match out {
        Ok(out) if out.status.success() => Ok(combined_output(&out)),
        Ok(out) => {
            eprintln!("core offline: {label}:");
            eprint!("{}", combined_output(&out));
            Err(1)
        }
        Err(err) => {
            eprintln!("core offline: {label}:");
            eprintln!("{err}");
            Err(1)
        }
    }
}

pub(crate) fn check_root(root: &Path) -> i32 {
    let mut fail = false;

    let tree_out = match run_cargo_tree(
        root,
        &["tree", "--locked", "-p", "indigo-core", "--edges", "normal"],
        "cargo tree failed",
    ) {
        Ok(out) => out,
        Err(code) => return code,
    };
    let names = parse_dep_names(&tree_out);
    for name in forbidden_dependency_names(&names) {
        println!("core offline: FAIL forbidden network dependency in indigo-core: {name}");
        fail = true;
    }

    let tokio_out = match run_cargo_tree(
        root,
        &[
            "tree",
            "--locked",
            "-p",
            "indigo-core",
            "--edges",
            "normal",
            "-e",
            "features",
            "-i",
            "tokio",
        ],
        "cargo tree (tokio features) failed",
    ) {
        Ok(out) => out,
        Err(code) => return code,
    };
    if tokio_net_feature_enabled(&tokio_out) {
        println!("core offline: FAIL tokio \"net\" feature is enabled for indigo-core");
        fail = true;
    }

    for finding in scan_source_tree(root) {
        println!("{finding}");
        fail = true;
    }

    if fail {
        println!("core offline: FAIL");
        1
    } else {
        println!("core offline: ok");
        0
    }
}

pub(crate) fn check_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return 0;
    }
    if !args.is_empty() {
        eprintln!("{USAGE}");
        return 2;
    }
    let root = crate::repo_root();
    check_root(&root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn unique_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "indigo-core-offline-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ))
    }

    fn pinned_binary_fixture() -> String {
        let mut out = String::new();
        for _ in 0..PIN_WANT {
            out.push_str(PIN_PROBE_IMPORT);
            out.push('\n');
            out.push_str(PIN_BLOCK_START);
            out.push('\n');
            out.push_str("            let tcp_errno = 13;\n");
            out.push_str(PIN_BLOCK_END);
            out.push('\n');
        }
        out.push_str("fn main() {}\n");
        out
    }

    #[test]
    fn clean_indigo_core_source_layer_passes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let findings = scan_source_tree(root);
        assert!(findings.is_empty(), "findings: {findings:?}");
        // The pinned denial blocks parse and the dependency parser accepts a
        // clean tree.
        let clean_tree =
            "indigo-core v0.0.0 (/repo/indigo-core)\n├── serde v1.0.0\n└── zeroize v1.8.1\n";
        let names = parse_dep_names(clean_tree);
        assert!(forbidden_dependency_names(&names).is_empty());
        assert!(!tokio_net_feature_enabled(
            "tokio v1.40.0\n└── tokio feature \"rt\"\n"
        ));
    }

    #[test]
    fn synthetic_fixture_fails_closed_on_injected_dependency_or_symbol() {
        // Dependency layer: forbidden crate names and tokio's net feature.
        let tree = "indigo-core v0.0.0 (/repo/indigo-core)\n\
                    ├── serde v1.0.0\n\
                    ├── reqwest v0.12.0\n\
                    ├── tokio-tungstenite v0.24.0\n\
                    └── trust-dns-resolver v0.23.0\n";
        let bad = forbidden_dependency_names(&parse_dep_names(tree));
        assert_eq!(
            bad,
            vec!["reqwest", "tokio-tungstenite", "trust-dns-resolver"]
        );
        assert!(tokio_net_feature_enabled(
            "tokio v1.40.0\n├── tokio feature \"net\"\n└── tokio feature \"rt\"\n"
        ));

        // Source layer: clean synthetic fixture passes; injecting a forbidden
        // symbol into the library or an unpinned binary line fails closed.
        let root = unique_root("fixture");
        fs::create_dir_all(root.join("indigo-core/src/bin")).unwrap();
        fs::write(root.join("indigo-core/src/lib.rs"), b"pub fn ok() {}\n").unwrap();
        fs::write(
            root.join("indigo-core/src/bin/indigo-core.rs"),
            pinned_binary_fixture().as_bytes(),
        )
        .unwrap();
        assert_eq!(scan_source_tree(&root), Vec::<String>::new());

        fs::write(
            root.join("indigo-core/src/lib.rs"),
            b"pub fn ok() {}\nuse std::net::TcpStream;\n",
        )
        .unwrap();
        let findings = scan_source_tree(&root);
        assert!(
            findings.iter().any(|f| f
                == "indigo-core/src/lib.rs:2: forbidden network pattern: use std::net::TcpStream;"),
            "findings: {findings:?}"
        );

        fs::write(root.join("indigo-core/src/lib.rs"), b"pub fn ok() {}\n").unwrap();
        let mut bin = pinned_binary_fixture();
        bin.push_str("fn injected() { let _ = UdpSocket::bind(\"0.0.0.0:0\"); }\n");
        fs::write(root.join("indigo-core/src/bin/indigo-core.rs"), bin).unwrap();
        let findings = scan_source_tree(&root);
        assert!(
            findings.iter().any(|f| f.starts_with(
                "indigo-core/src/bin/indigo-core.rs:22: forbidden network pattern: fn injected()"
            )),
            "findings: {findings:?}"
        );

        // Removing one pinned block is a pin error (fail closed).
        let broken = pinned_binary_fixture().replacen(PIN_BLOCK_START, "// removed", 1);
        fs::write(root.join("indigo-core/src/bin/indigo-core.rs"), broken).unwrap();
        let findings = scan_source_tree(&root);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("pin error: expected 5 denial-probe start lines, found 4")),
            "findings: {findings:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}

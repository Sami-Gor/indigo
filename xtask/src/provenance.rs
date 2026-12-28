//! Provenance stamps for Indigo-built VioletOS QEMU images, ported from the
//! retired Python `image_provenance.py` tool.
//!
//! The Stage 3 E2E and live-IPC package commands write a JSON stamp next to
//! the built image (`indigo-image-provenance.json`). The journey runners verify
//! the stamp before reusing an existing `initfs.cpio` and rebuild it when the
//! source commit, build inputs, VioletOS tree, or image artifacts no longer
//! match.
//!
//! Only commit/tree ids, relative input labels and SHA-256 digests are recorded;
//! no absolute host paths, credentials, tokens or secret contents are stored.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub(crate) const STAMP_NAME: &str = "indigo-image-provenance.json";
const SCHEMA: u64 = 1;
pub(crate) const KINDS: [&str; 2] = ["stage3-e2e", "stage3-live-ipc"];
/// Image artifacts hashed into every stamp.
pub(crate) const IMAGE_ARTIFACTS: [&str; 3] = ["initfs.cpio", "qemu64.json", "qemu64.bin"];

const PROVENANCE_USAGE: &str = "usage: cargo xtask provenance <write|verify|check> --kind <stage3-e2e|stage3-live-ipc> [--repo DIR] --violet DIR --image DIR [--state DIR]";

pub(crate) fn help_requested(args: &[String]) -> bool {
    args.first().map(|s| s.as_str()) == Some("help")
        || args.iter().any(|a| a == "--help" || a == "-h")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProvenanceError(String);

impl std::fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProvenanceError {}

type Result<T> = std::result::Result<T, ProvenanceError>;

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(ProvenanceError(msg.into()))
}

pub(crate) struct CheckResult {
    pub(crate) ok: bool,
    pub(crate) reason: String,
    pub(crate) stamp: Option<Value>,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    to_hex(&h.finalize())
}

fn sha256_file(path: &Path, label: &str) -> Result<String> {
    let mut f = File::open(path)
        .map_err(|_| ProvenanceError(format!("cannot read build input: {label}")))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 1024 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| ProvenanceError(format!("cannot read build input: {label}")))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(to_hex(&h.finalize()))
}

fn git_output(cwd: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .map_err(|_| ProvenanceError(format!("git {} failed", args.join(" "))))?;
    if !out.status.success() {
        return err(format!("git {} failed", args.join(" ")));
    }
    Ok(out.stdout)
}

fn git_text(cwd: &Path, args: &[&str]) -> Result<String> {
    let bytes = git_output(cwd, args)?;
    match String::from_utf8(bytes) {
        Ok(s) => Ok(s.trim().to_string()),
        Err(_) => err(format!("git {} failed", args.join(" "))),
    }
}

fn is_git_worktree(path: &Path) -> bool {
    match git_output(path, &["rev-parse", "--is-inside-work-tree"]) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim() == "true",
        Err(_) => false,
    }
}

fn source_identity(repo: &Path, violet: &Path) -> Result<Vec<(&'static str, Value)>> {
    if !repo.join(".git").exists() && !is_git_worktree(repo) {
        return err("repo is not a git worktree");
    }
    if !is_git_worktree(violet) {
        return err("VioletOS directory is not a git worktree");
    }
    let indigo_commit = git_text(repo, &["rev-parse", "HEAD"])?;
    let indigo_tree = git_text(repo, &["rev-parse", "HEAD^{tree}"])?;
    let indigo_diff = git_output(repo, &["diff", "--binary", "HEAD", "--"])?;
    let violetos_commit = git_text(violet, &["rev-parse", "HEAD"])?;
    let violetos_tree = git_text(violet, &["rev-parse", "HEAD^{tree}"])?;
    let violetos_diff = git_output(violet, &["diff", "--binary", "HEAD", "--"])?;
    Ok(vec![
        ("indigo_commit", Value::String(indigo_commit)),
        ("indigo_tree", Value::String(indigo_tree)),
        (
            "indigo_diff_sha256",
            Value::String(sha256_bytes(&indigo_diff)),
        ),
        ("violetos_commit", Value::String(violetos_commit)),
        ("violetos_tree", Value::String(violetos_tree)),
        (
            "violetos_diff_sha256",
            Value::String(sha256_bytes(&violetos_diff)),
        ),
    ])
}

fn dir_files(base: &Path, label_prefix: &str) -> Vec<(String, PathBuf)> {
    fn walk(dir: &Path, base: &Path, label_prefix: &str, out: &mut Vec<(String, PathBuf)>) {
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
                walk(&path, base, label_prefix, out);
            } else if md.is_file() {
                if let Ok(rel) = path.strip_prefix(base) {
                    let mut label = String::from(label_prefix);
                    let mut first = true;
                    for comp in rel.components() {
                        let part = comp.as_os_str().to_string_lossy();
                        if first {
                            first = false;
                        } else {
                            label.push('/');
                        }
                        label.push_str(&part);
                    }
                    out.push((label, path));
                }
            }
        }
    }
    let mut out = Vec::new();
    if base.is_dir() {
        walk(base, base, label_prefix, &mut out);
    }
    out
}

fn build_inputs(repo: &Path, kind: &str, state: Option<&Path>) -> Result<Vec<(String, String)>> {
    if !KINDS.contains(&kind) {
        return err(format!("unknown image kind: {kind}"));
    }
    let mut items: Vec<(String, PathBuf)> = vec![
        (
            "repo/violetos-pin.txt".to_string(),
            repo.join("violetos-pin.txt"),
        ),
        (
            "repo/patches/violetos-test-stage1.patch".to_string(),
            repo.join("patches/violetos-test-stage1.patch"),
        ),
        (
            "repo/xtask/Cargo.toml".to_string(),
            repo.join("xtask/Cargo.toml"),
        ),
        (
            "repo/xtask/src/fsutil.rs".to_string(),
            repo.join("xtask/src/fsutil.rs"),
        ),
        (
            "repo/xtask/src/main.rs".to_string(),
            repo.join("xtask/src/main.rs"),
        ),
        (
            "repo/xtask/src/package.rs".to_string(),
            repo.join("xtask/src/package.rs"),
        ),
        (
            "repo/xtask/src/provenance.rs".to_string(),
            repo.join("xtask/src/provenance.rs"),
        ),
    ];
    let binaries: &[&str];
    if kind == "stage3-e2e" {
        let Some(state) = state else {
            return err("state directory is required for stage3-e2e provenance");
        };
        binaries = &["indigo-core", "indigo-net"];
        items.extend(dir_files(&repo.join("stage1-apps"), "repo/stage1-apps/"));
        for name in ["test-config.json", "ca.pem"] {
            items.push((format!("state/{name}"), state.join(name)));
        }
    } else {
        binaries = &["indigo-core-live", "indigo-ui-live", "indigo-net"];
        items.extend(dir_files(&repo.join("stage1-apps"), "repo/stage1-apps/"));
        items.extend(dir_files(
            &repo.join("stage3-live-apps"),
            "repo/stage3-live-apps/",
        ));
    }
    let rel_bin = Path::new("target/aarch64-unknown-linux-musl/release");
    for name in binaries {
        items.push((
            format!("target/aarch64-unknown-linux-musl/release/{name}"),
            repo.join(rel_bin).join(name),
        ));
    }

    let mut hashed = Vec::with_capacity(items.len());
    for (label, path) in items {
        if !path.is_file() {
            return err(format!("missing build input: {label}"));
        }
        let digest = sha256_file(&path, &label)?;
        hashed.push((label, digest));
    }
    hashed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(hashed)
}

fn artifact_hashes(image: &Path) -> Result<Map<String, Value>> {
    let mut artifacts: Vec<(String, Value)> = Vec::new();
    for name in IMAGE_ARTIFACTS {
        let path = image.join(name);
        if !path.is_file() {
            return err(format!("missing image artifact: {name}"));
        }
        let digest = sha256_file(&path, name)
            .map_err(|_| ProvenanceError(format!("cannot read image artifact: {name}")))?;
        artifacts.push((name.to_string(), Value::String(digest)));
    }
    artifacts.sort_by(|a, b| a.0.cmp(&b.0));
    let mut map = Map::new();
    for (k, v) in artifacts {
        map.insert(k, v);
    }
    Ok(map)
}

fn sorted_object(entries: Vec<(&str, Value)>) -> Value {
    let mut entries = entries;
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut map = Map::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    Value::Object(map)
}

pub(crate) fn compute_stamp(
    repo: &Path,
    kind: &str,
    image: &Path,
    violet: &Path,
    state: Option<&Path>,
) -> Result<Value> {
    let pin_path = repo.join("violetos-pin.txt");
    if !pin_path.is_file() {
        return err("missing build input: violetos-pin.txt");
    }
    let inputs = build_inputs(repo, kind, state)?;
    let inputs_value = Value::Array(
        inputs
            .iter()
            .map(|(label, digest)| {
                Value::Array(vec![
                    Value::String(label.clone()),
                    Value::String(digest.clone()),
                ])
            })
            .collect(),
    );
    let compact = serde_json::to_string(&inputs_value)
        .map_err(|_| ProvenanceError("cannot serialize build inputs".to_string()))?;
    let build_inputs_sha256 = sha256_bytes(compact.as_bytes());
    let violetos_pin = fs::read_to_string(&pin_path)
        .map_err(|_| ProvenanceError("missing build input: violetos-pin.txt".to_string()))?
        .trim()
        .to_string();
    let artifacts = artifact_hashes(image)?;
    let mut entries: Vec<(&str, Value)> = vec![
        ("schema", Value::from(SCHEMA)),
        ("kind", Value::String(kind.to_string())),
        ("violetos_pin", Value::String(violetos_pin)),
        ("build_inputs_sha256", Value::String(build_inputs_sha256)),
        ("inputs", inputs_value),
        ("artifacts", Value::Object(artifacts)),
    ];
    entries.extend(source_identity(repo, violet)?);
    Ok(sorted_object(entries))
}

pub(crate) fn write_stamp(
    repo: &Path,
    kind: &str,
    image: &Path,
    violet: &Path,
    state: Option<&Path>,
) -> Result<Value> {
    let stamp = compute_stamp(repo, kind, image, violet, state)?;
    if !image.is_dir() {
        return err("image directory does not exist");
    }
    let dest = image.join(STAMP_NAME);
    let tmp = image.join(format!("{STAMP_NAME}.tmp"));
    let mut text = serde_json::to_string_pretty(&stamp)
        .map_err(|_| ProvenanceError("cannot serialize provenance stamp".to_string()))?;
    text.push('\n');
    fs::write(&tmp, text)
        .map_err(|e| ProvenanceError(format!("cannot write provenance stamp: {e}")))?;
    if let Err(e) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return err(format!("cannot write provenance stamp: {e}"));
    }
    Ok(stamp)
}

pub(crate) fn read_stamp(image: &Path) -> Option<Value> {
    let path = image.join(STAMP_NAME);
    if !path.is_file() {
        return None;
    }
    let text = fs::read_to_string(&path).ok()?;
    let data: Value = serde_json::from_str(&text).ok()?;
    if data.is_object() {
        Some(data)
    } else {
        None
    }
}

pub(crate) fn check_stamp(
    repo: &Path,
    kind: &str,
    image: &Path,
    violet: &Path,
    state: Option<&Path>,
) -> CheckResult {
    let existing = match read_stamp(image) {
        Some(stamp) => stamp,
        None => {
            return CheckResult {
                ok: false,
                reason: "missing or unreadable provenance stamp".to_string(),
                stamp: None,
            }
        }
    };
    let expected = match compute_stamp(repo, kind, image, violet, state) {
        Ok(stamp) => stamp,
        Err(e) => {
            return CheckResult {
                ok: false,
                reason: e.to_string(),
                stamp: Some(existing),
            }
        }
    };
    if existing == expected {
        return CheckResult {
            ok: true,
            reason: String::new(),
            stamp: Some(existing),
        };
    }
    let mut keys = BTreeSet::new();
    if let Some(obj) = existing.as_object() {
        keys.extend(obj.keys().cloned());
    }
    if let Some(obj) = expected.as_object() {
        keys.extend(obj.keys().cloned());
    }
    let changed: Vec<String> = keys
        .into_iter()
        .filter(|k| existing.get(k) != expected.get(k))
        .collect();
    CheckResult {
        ok: false,
        reason: format!("provenance mismatch: {}", changed.join(",")),
        stamp: Some(existing),
    }
}

fn stamp_field<'a>(stamp: &'a Value, key: &str) -> &'a str {
    stamp.get(key).and_then(Value::as_str).unwrap_or("")
}

pub(crate) fn wrote_line(stamp: &Value) -> String {
    format!(
        "image-provenance: wrote kind={} indigo_commit={} violetos_commit={} inputs_sha256={}",
        stamp_field(stamp, "kind"),
        stamp_field(stamp, "indigo_commit"),
        stamp_field(stamp, "violetos_commit"),
        stamp_field(stamp, "build_inputs_sha256"),
    )
}

fn ok_line(stamp: &Value) -> String {
    format!(
        "image-provenance: ok kind={} indigo_commit={} violetos_commit={} inputs_sha256={}",
        stamp_field(stamp, "kind"),
        stamp_field(stamp, "indigo_commit"),
        stamp_field(stamp, "violetos_commit"),
        stamp_field(stamp, "build_inputs_sha256"),
    )
}

fn usage_exit(msg: &str) -> ! {
    eprintln!("xtask: {msg}");
    eprintln!("{PROVENANCE_USAGE}");
    exit(2)
}

pub(crate) fn provenance_cli(args: &[String]) {
    if help_requested(args) {
        println!("{PROVENANCE_USAGE}");
        return;
    }
    let Some((command, rest)) = args.split_first() else {
        usage_exit("missing provenance subcommand");
    };
    let write = match command.as_str() {
        "write" => true,
        "verify" | "check" => false,
        _ => usage_exit("unknown provenance subcommand"),
    };
    let mut kind: Option<String> = None;
    let mut repo: Option<PathBuf> = None;
    let mut violet: Option<PathBuf> = None;
    let mut image: Option<PathBuf> = None;
    let mut state: Option<PathBuf> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = &rest[i];
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (arg.as_str(), None),
        };
        let value = if let Some(v) = inline {
            v
        } else {
            i += 1;
            if i >= rest.len() {
                usage_exit(&format!("missing value for {name}"));
            }
            rest[i].clone()
        };
        match name {
            "--kind" => kind = Some(value),
            "--repo" => repo = Some(PathBuf::from(value)),
            "--violet" => violet = Some(PathBuf::from(value)),
            "--image" => image = Some(PathBuf::from(value)),
            "--state" => state = Some(PathBuf::from(value)),
            _ => usage_exit(&format!("unknown argument '{arg}'")),
        }
        i += 1;
    }
    let kind = match kind {
        Some(k) => k,
        None => usage_exit("missing --kind"),
    };
    if !KINDS.contains(&kind.as_str()) {
        usage_exit(&format!(
            "invalid image kind '{kind}' (expected one of {})",
            KINDS.join(", ")
        ));
    }
    let repo = repo.unwrap_or_else(crate::repo_root);
    let violet = match violet {
        Some(v) => v,
        None => usage_exit("missing --violet"),
    };
    let image = match image {
        Some(p) => p,
        None => usage_exit("missing --image"),
    };
    if write {
        match write_stamp(&repo, &kind, &image, &violet, state.as_deref()) {
            Ok(stamp) => println!("{}", wrote_line(&stamp)),
            Err(e) => {
                eprintln!("image-provenance: {e}");
                exit(1);
            }
        }
    } else {
        let result = check_stamp(&repo, &kind, &image, &violet, state.as_deref());
        if !result.ok {
            eprintln!("image-provenance: stale image: {}", result.reason);
            exit(1);
        }
        let Some(stamp) = result.stamp else {
            eprintln!("image-provenance: stale image: missing or unreadable provenance stamp");
            exit(1);
        };
        println!("{}", ok_line(&stamp));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct Fixture {
        base: PathBuf,
        repo: PathBuf,
        violet: PathBuf,
        image: PathBuf,
        state: PathBuf,
    }

    fn unique_base(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "indigo-provenance-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ))
    }

    fn git(cwd: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(cwd)
            .args(["-c", "user.name=Indigo Test"])
            .args(["-c", "user.email=test@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn init_repo(path: &Path) {
        fs::create_dir_all(path).unwrap();
        let out = Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(path)
            .output()
            .expect("git init");
        assert!(out.status.success());
        git(path, &["add", "-A"]);
        git(path, &["commit", "-q", "-m", "fixture"]);
    }

    fn write_file(path: &Path, contents: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn fixture(tag: &str, kind: &str) -> Fixture {
        let base = unique_base(tag);
        let repo = base.join("repo");
        let violet = base.join("violet");
        let image = base.join("image");
        let state = base.join("state");
        for dir in [&repo, &violet, &image, &state] {
            fs::create_dir_all(dir).unwrap();
        }
        write_file(
            &repo.join("violetos-pin.txt"),
            b"262b9f2ac2a462dc34b758f72cc566b5e422dd0c\n",
        );
        write_file(
            &repo.join("patches/violetos-test-stage1.patch"),
            b"diff --git a/apps/open/home/src/edit.rs b/apps/open/home/src/edit.rs\n",
        );
        write_file(
            &repo.join("xtask/Cargo.toml"),
            b"[package]\nname = \"xtask\"\n",
        );
        for name in ["fsutil.rs", "main.rs", "package.rs", "provenance.rs"] {
            write_file(
                &repo.join("xtask/src").join(name),
                format!("// fixture {name}\n").as_bytes(),
            );
        }
        for app in ["indigo-core", "indigo-net"] {
            write_file(
                &repo.join("stage1-apps").join(app).join("app.txt"),
                app.as_bytes(),
            );
            write_file(
                &repo.join("stage1-apps").join(app).join("manifest.txt"),
                b"caps: net\n",
            );
        }
        let bin_dir = repo.join("target/aarch64-unknown-linux-musl/release");
        let binaries: &[&str] = if kind == "stage3-e2e" {
            &["indigo-core", "indigo-net"]
        } else {
            for app in ["indigo-core", "indigo-ui"] {
                write_file(
                    &repo.join("stage3-live-apps").join(app).join("app.txt"),
                    app.as_bytes(),
                );
                write_file(
                    &repo.join("stage3-live-apps").join(app).join("manifest.txt"),
                    b"ipc: connect indigo-net\n",
                );
            }
            &["indigo-core-live", "indigo-ui-live", "indigo-net"]
        };
        for bin in binaries {
            write_file(&bin_dir.join(bin), format!("binary {bin}").as_bytes());
        }
        write_file(&state.join("test-config.json"), b"{}\n");
        write_file(&state.join("ca.pem"), b"-----BEGIN CERTIFICATE-----\n");
        write_file(&image.join("initfs.cpio"), b"cpio-bytes");
        write_file(&image.join("qemu64.json"), b"{\"x\":1}\n");
        write_file(&image.join("qemu64.bin"), b"qemu-bytes");
        init_repo(&repo);
        write_file(&violet.join("README.md"), b"violet fixture\n");
        init_repo(&violet);
        Fixture {
            base,
            repo,
            violet,
            image,
            state,
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn stamp_path(fx: &Fixture) -> PathBuf {
        fx.image.join(STAMP_NAME)
    }

    fn write_json(path: &Path, value: &Value) {
        let mut text = serde_json::to_string_pretty(value).unwrap();
        text.push('\n');
        fs::write(path, text).unwrap();
    }

    #[test]
    fn valid_stamp_writes_and_verifies_for_both_kinds() {
        let fx = fixture("valid-e2e", "stage3-e2e");
        let stamp = write_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        )
        .unwrap();
        assert!(stamp_path(&fx).is_file());
        let text = fs::read_to_string(stamp_path(&fx)).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, stamp);
        assert_eq!(parsed["schema"], 1);
        assert_eq!(parsed["kind"], "stage3-e2e");
        assert_eq!(
            parsed["violetos_pin"],
            "262b9f2ac2a462dc34b758f72cc566b5e422dd0c"
        );
        assert_eq!(
            parsed["indigo_commit"],
            git(&fx.repo, &["rev-parse", "HEAD"])
        );
        assert_eq!(
            parsed["indigo_tree"],
            git(&fx.repo, &["rev-parse", "HEAD^{tree}"])
        );
        assert_eq!(parsed["indigo_diff_sha256"], sha256_bytes(b""));
        assert_eq!(
            parsed["violetos_commit"],
            git(&fx.violet, &["rev-parse", "HEAD"])
        );
        assert_eq!(
            parsed["artifacts"]["initfs.cpio"],
            sha256_bytes(b"cpio-bytes")
        );
        assert_eq!(
            parsed["artifacts"]["qemu64.json"],
            sha256_bytes(b"{\"x\":1}\n")
        );
        assert_eq!(
            parsed["artifacts"]["qemu64.bin"],
            sha256_bytes(b"qemu-bytes")
        );
        assert_eq!(
            parsed["build_inputs_sha256"],
            sha256_bytes(serde_json::to_string(&parsed["inputs"]).unwrap().as_bytes())
        );
        let labels: Vec<&str> = parsed["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| pair.as_array().unwrap()[0].as_str().unwrap())
            .collect();
        assert!(labels.windows(2).all(|w| w[0] <= w[1]));
        for expected in [
            "repo/xtask/src/provenance.rs",
            "repo/stage1-apps/indigo-core/manifest.txt",
            "state/test-config.json",
            "target/aarch64-unknown-linux-musl/release/indigo-core",
        ] {
            assert!(labels.contains(&expected), "missing input label {expected}");
        }
        assert!(!labels.iter().any(|l| l.contains("image_provenance.py")));
        let checked = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(checked.ok, "{}", checked.reason);
        assert_eq!(checked.reason, "");
        assert_eq!(checked.stamp, Some(parsed));

        let live = fixture("valid-live", "stage3-live-ipc");
        let live_stamp = write_stamp(
            &live.repo,
            "stage3-live-ipc",
            &live.image,
            &live.violet,
            None,
        )
        .unwrap();
        assert_eq!(live_stamp["kind"], "stage3-live-ipc");
        let live_labels: Vec<&str> = live_stamp["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| pair.as_array().unwrap()[0].as_str().unwrap())
            .collect();
        assert!(live_labels.contains(&"repo/stage3-live-apps/indigo-ui/manifest.txt"));
        assert!(live_labels.contains(&"target/aarch64-unknown-linux-musl/release/indigo-ui-live"));
        assert!(!live_labels.iter().any(|l| l.starts_with("state/")));
        let live_checked = check_stamp(
            &live.repo,
            "stage3-live-ipc",
            &live.image,
            &live.violet,
            None,
        );
        assert!(live_checked.ok, "{}", live_checked.reason);
        assert_eq!(live_checked.stamp, Some(live_stamp));
    }

    #[test]
    fn tampered_stamp_fields_and_artifacts_fail_closed() {
        let fx = fixture("tamper", "stage3-e2e");
        let expected = write_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        )
        .unwrap();

        let mut tampered = expected.clone();
        tampered["indigo_commit"] = Value::String("0".repeat(40));
        write_json(&stamp_path(&fx), &tampered);
        let res = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(!res.ok);
        assert_eq!(res.reason, "provenance mismatch: indigo_commit");
        assert!(res.stamp.is_some());

        let mut tampered = expected.clone();
        tampered["build_inputs_sha256"] = Value::String("f".repeat(64));
        write_json(&stamp_path(&fx), &tampered);
        let res = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(!res.ok);
        assert_eq!(res.reason, "provenance mismatch: build_inputs_sha256");

        let mut tampered = expected.clone();
        tampered["artifacts"]["initfs.cpio"] = Value::String("a".repeat(64));
        write_json(&stamp_path(&fx), &tampered);
        let res = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(!res.ok);
        assert_eq!(res.reason, "provenance mismatch: artifacts");

        // Replacing the image artifact itself also fails closed.
        write_json(&stamp_path(&fx), &expected);
        write_file(&fx.image.join("initfs.cpio"), b"different cpio-bytes");
        let res = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(!res.ok);
        assert_eq!(res.reason, "provenance mismatch: artifacts");
    }

    #[test]
    fn missing_or_corrupt_stamp_fails_closed() {
        let fx = fixture("corrupt", "stage3-e2e");
        let res = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(!res.ok);
        assert_eq!(res.reason, "missing or unreadable provenance stamp");
        assert!(res.stamp.is_none());

        fs::write(stamp_path(&fx), b"{\"schema\": 1, \"kind\":").unwrap();
        let res = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(!res.ok);
        assert_eq!(res.reason, "missing or unreadable provenance stamp");
        assert!(res.stamp.is_none());

        fs::write(stamp_path(&fx), b"[]\n").unwrap();
        let res = check_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        );
        assert!(!res.ok);
        assert_eq!(res.reason, "missing or unreadable provenance stamp");
        assert!(res.stamp.is_none());

        fs::remove_file(fx.image.join("qemu64.bin")).unwrap();
        let err = write_stamp(
            &fx.repo,
            "stage3-e2e",
            &fx.image,
            &fx.violet,
            Some(&fx.state),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "missing image artifact: qemu64.bin");
    }

    #[test]
    fn stage3_build_and_package_tables_resolve_expected_targets_and_artifacts() {
        let e2e = crate::stage_spec("stage3-e2e").expect("stage3-e2e build stage");
        assert_eq!(e2e.name, "stage3-e2e");
        assert_eq!(e2e.bins, &["indigo-core", "indigo-net"]);
        assert_eq!(
            e2e.features,
            Some(
                "indigo-net/violetos-standin,indigo-core/e2e-proof,indigo-net/cp3-proof,indigo-net/e2e-proof,indigo-core/test-homeserver,indigo-net/test-homeserver"
            )
        );
        assert_eq!(e2e.default_violet, "../violetos-indigo-base");
        assert!(e2e.musl_sysroot);

        let live = crate::stage_spec("stage3-live-ipc").expect("stage3-live-ipc build stage");
        assert_eq!(live.name, "stage3-live-ipc");
        assert_eq!(
            live.bins,
            &["indigo-core-live", "indigo-ui-live", "indigo-net"]
        );
        assert_eq!(
            live.features,
            Some("indigo-core/live-ui-proof,indigo-ui/live-ui-proof")
        );
        assert_eq!(live.default_violet, "../violetos-indigo-base");
        assert!(live.musl_sysroot);

        let e2e_pkg = crate::package::package_spec("stage3-e2e").expect("stage3-e2e package");
        assert_eq!(e2e_pkg.kind, crate::package::PackageKind::Stage3E2e);
        assert_eq!(e2e_pkg.default_violet, "../violetos-indigo-base");
        let live_pkg = crate::package::package_spec("stage3-live-ipc").expect("live package");
        assert_eq!(live_pkg.kind, crate::package::PackageKind::Stage3LiveIpc);
        assert_eq!(live_pkg.default_violet, "../violetos-indigo-base");

        assert_eq!(
            IMAGE_ARTIFACTS,
            ["initfs.cpio", "qemu64.json", "qemu64.bin"]
        );
    }
}

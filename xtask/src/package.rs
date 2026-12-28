//! Packaging, ported from scripts/package-*-aarch64.sh and the retired Stage 3
//! E2E / live-IPC scripts. Kept behaviour-identical to the shell scripts that
//! remain for the earlier stages; the Stage 3 commands also write the image
//! provenance stamp via `provenance.rs`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

use crate::{env_nonempty, fail, repo_root};

pub(crate) struct Package {
    pub(crate) name: &'static str,
    pub(crate) default_violet: &'static str,
    pub(crate) kind: PackageKind,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PackageKind {
    Probe,
    Stage1,
    Cp2,
    Homeserver(&'static str),
    Stage3E2e,
    Stage3LiveIpc,
}

pub(crate) const PACKAGES: &[Package] = &[
    Package {
        name: "probe",
        default_violet: "violetos",
        kind: PackageKind::Probe,
    },
    Package {
        name: "stage1",
        default_violet: "../violetos-indigo-base",
        kind: PackageKind::Stage1,
    },
    Package {
        name: "cp2",
        default_violet: "../violetos-indigo-base",
        kind: PackageKind::Cp2,
    },
    Package {
        name: "cp3",
        default_violet: "../violetos-indigo-base",
        kind: PackageKind::Homeserver("cp3"),
    },
    Package {
        name: "cp4",
        default_violet: "../violetos-indigo-base",
        kind: PackageKind::Homeserver("cp4"),
    },
    Package {
        name: "stage3-e2e",
        default_violet: "../violetos-indigo-base",
        kind: PackageKind::Stage3E2e,
    },
    Package {
        name: "stage3-live-ipc",
        default_violet: "../violetos-indigo-base",
        kind: PackageKind::Stage3LiveIpc,
    },
];

pub(crate) fn package_spec(name: &str) -> Option<&'static Package> {
    PACKAGES.iter().find(|p| p.name == name)
}

pub const PACKAGE_USAGE: &str =
    "usage: cargo xtask package <probe|stage1|cp2|cp3|cp4|stage3-e2e|stage3-live-ipc>";

fn lossy(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Strip Rust's " (os error N)" suffix so messages read like the shell's.
fn os_reason(e: &std::io::Error) -> String {
    let reason = e.to_string();
    match reason.rfind(" (os error") {
        Some(i) => reason[..i].to_string(),
        None => reason,
    }
}

fn exit_like_bash(status: std::process::ExitStatus) -> ! {
    if let Some(sig) = status.signal() {
        exit(128 + sig);
    }
    exit(status.code().unwrap_or(1))
}

fn release_bin(root: &Path, name: &str) -> PathBuf {
    root.join("target/aarch64-unknown-linux-musl/release")
        .join(name)
}

/// cp(1): on failure print "cp: <src>: <reason>" and exit 1.
fn cp(src: &Path, dst: &Path) {
    if let Err(e) = fs::copy(src, dst) {
        eprintln!("cp: {}: {}", lossy(src), os_reason(&e));
        exit(1);
    }
}

fn mkdir_p(p: &Path) {
    if let Err(e) = crate::fsutil::create_dir_all_700(p) {
        eprintln!("mkdir: {}: {}", lossy(p), os_reason(&e));
        exit(1);
    }
}

fn chmod(p: &Path, mode: u32) {
    if let Err(e) = fs::set_permissions(p, fs::Permissions::from_mode(mode)) {
        eprintln!("chmod: {}: {}", lossy(p), os_reason(&e));
        exit(1);
    }
}

/// [ -s file ]
fn nonempty(p: &Path) -> bool {
    fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)
}

/// python3 -c 'import secrets; print(secrets.token_urlsafe(24))': 24 random
/// bytes, URL-safe base64 without padding, plus a newline.
fn token_urlsafe_24() -> String {
    let mut buf = [0u8; 24];
    let mut f =
        fs::File::open("/dev/urandom").unwrap_or_else(|e| fail(&format!("/dev/urandom: {e}")));
    std::io::Read::read_exact(&mut f, &mut buf)
        .unwrap_or_else(|e| fail(&format!("/dev/urandom: {e}")));
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for chunk in buf.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            s.push(char::from(ALPHA[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    s.push('\n');
    s
}

/// grep -q PATTERN file: true when found; a missing file counts as not found.
fn grep_q(pattern: &str, file: &Path) -> bool {
    fs::read(file)
        .map(|d| String::from_utf8_lossy(&d).contains(pattern))
        .unwrap_or(false)
}

fn apply_home_patch(root: &Path) {
    if !grep_q("\"indigo-core\"", Path::new("apps/open/home/src/edit.rs")) {
        match Command::new("git")
            .arg("apply")
            .arg(root.join("patches/violetos-test-stage1.patch"))
            .status()
        {
            Ok(s) if s.success() => {}
            Ok(s) => exit_like_bash(s),
            Err(e) => {
                eprintln!("git: {e}");
                exit(127);
            }
        }
    }
}

fn cd_violet(violet: &Path) {
    if let Err(e) = env::set_current_dir(violet) {
        eprintln!("cd: {}: {}", lossy(violet), os_reason(&e));
        exit(1);
    }
}

fn make_qemu_image(envs: &[(&str, PathBuf)]) {
    let mut cmd = Command::new("make");
    cmd.arg("qemu-image");
    // `cargo xtask` runs under `cargo run`, which exports the toolchain that
    // Indigo's rust-toolchain file selected (RUSTUP_TOOLCHAIN, with
    // RUSTUP_TOOLCHAIN_SOURCE=toolchain-file). The shell scripts are not run
    // through cargo, so drop that injected value and let VioletOS's own cargo
    // pick its toolchain exactly as it does for the scripts. A toolchain the
    // caller set explicitly (source "env") is passed through, as in the scripts.
    if env::var_os("RUSTUP_TOOLCHAIN_SOURCE").as_deref()
        == Some(std::ffi::OsStr::new("toolchain-file"))
    {
        cmd.env_remove("RUSTUP_TOOLCHAIN");
        cmd.env_remove("RUSTUP_TOOLCHAIN_SOURCE");
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    match cmd.status() {
        Ok(s) if s.success() => {}
        Ok(s) => exit_like_bash(s),
        Err(_) => {
            eprintln!("make: command not found");
            exit(127);
        }
    }
}

fn is_executable(p: &Path) -> bool {
    fs::metadata(p)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn require_executable(p: &Path, build_stage: &str) {
    if !is_executable(p) {
        eprintln!(
            "missing {}; run cargo xtask build {}",
            lossy(p),
            build_stage
        );
        exit(1);
    }
}

/// rm -rf the owned output directory, refusing a symlinked path, then create
/// it with mode 0o700.
fn reset_dir_700(p: &Path) {
    match fs::symlink_metadata(p) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                eprintln!("refusing symlinked output directory: {}", lossy(p));
                exit(1);
            }
            let res = if md.is_dir() {
                fs::remove_dir_all(p)
            } else {
                fs::remove_file(p)
            };
            if let Err(e) = res {
                eprintln!("rm: {}: {}", lossy(p), os_reason(&e));
                exit(1);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            eprintln!("rm: {}: {}", lossy(p), os_reason(&e));
            exit(1);
        }
    }
    mkdir_p(p);
}

/// Prepend VioletOS's pinned 1.91.1 toolchain bin dir when present, as the
/// Stage 3 package scripts do for `make qemu-image`.
fn violet_make_path() -> OsString {
    let path = env::var_os("PATH").unwrap_or_default();
    if let Some(home) = env::var_os("HOME") {
        let toolchains = PathBuf::from(home).join(".rustup/toolchains");
        if let Ok(entries) = fs::read_dir(&toolchains) {
            let mut bins: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name();
                    let name = name.to_str()?;
                    if !name.starts_with("1.91.1-") {
                        return None;
                    }
                    let bin = e.path().join("bin");
                    if is_executable(&bin.join("rustc")) {
                        Some(bin)
                    } else {
                        None
                    }
                })
                .collect();
            bins.sort();
            if let Some(bin) = bins.first() {
                let mut combined = bin.clone().into_os_string();
                combined.push(":");
                combined.push(path);
                return combined;
            }
        }
    }
    path
}

fn write_provenance_or_exit(
    repo: &Path,
    kind: &str,
    image: &Path,
    violet: &Path,
    state: Option<&Path>,
) {
    match crate::provenance::write_stamp(repo, kind, image, violet, state) {
        Ok(stamp) => println!("{}", crate::provenance::wrote_line(&stamp)),
        Err(e) => {
            eprintln!("image-provenance: {e}");
            exit(1);
        }
    }
}

pub fn package(stage: &str) {
    let pkg = match package_spec(stage) {
        Some(p) => p,
        None => {
            eprintln!("xtask: unknown package stage '{stage}'");
            eprintln!("{PACKAGE_USAGE}");
            exit(2);
        }
    };
    let root = repo_root();
    let violet = match env_nonempty("VIOLETOS_DIR") {
        Some(v) => PathBuf::from(v),
        None => root.join(pkg.default_violet),
    };
    match pkg.kind {
        PackageKind::Probe => {
            cp(
                &release_bin(&root, "indigo-probe"),
                &root.join("initfs-extra/apps/indigo-probe"),
            );
            cd_violet(&violet);
            make_qemu_image(&[
                ("VIOLET_INITFS_EXTRA", root.join("initfs-extra")),
                ("VIOLET_OPEN_EXTRA_APPS", root.join("probe-apps")),
            ]);
        }
        PackageKind::Stage1 => {
            let extra = root.join("initfs-extra-stage1");
            mkdir_p(&extra);
            mkdir_p(&extra.join("apps"));
            cp(
                &release_bin(&root, "indigo-core"),
                &extra.join("apps/indigo-core"),
            );
            cp(
                &release_bin(&root, "indigo-net"),
                &extra.join("apps/indigo-net"),
            );
            cd_violet(&violet);
            apply_home_patch(&root);
            make_qemu_image(&[
                ("VIOLET_INITFS_EXTRA", extra),
                ("VIOLET_OPEN_EXTRA_APPS", root.join("stage1-apps")),
            ]);
        }
        PackageKind::Cp2 => {
            let out = root.join("build/cp2");
            mkdir_p(&out);
            mkdir_p(&out.join("initfs-extra/apps"));
            mkdir_p(&out.join("initfs-extra/etc/indigo"));
            cp(
                &release_bin(&root, "indigo-core"),
                &out.join("initfs-extra/apps/indigo-core"),
            );
            cp(
                &release_bin(&root, "indigo-net"),
                &out.join("initfs-extra/apps/indigo-net"),
            );
            let unlock = out.join("unlock.txt");
            if !nonempty(&unlock) {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o666)
                    .open(&unlock)
                    .unwrap_or_else(|e| {
                        eprintln!("{}: {}", lossy(&unlock), os_reason(&e));
                        exit(1)
                    });
                f.write_all(token_urlsafe_24().as_bytes())
                    .unwrap_or_else(|e| fail(&format!("write unlock: {e}")));
                drop(f);
                chmod(&unlock, 0o600);
            }
            cp(&unlock, &out.join("initfs-extra/etc/indigo/cp2-unlock"));
            cd_violet(&violet);
            apply_home_patch(&root);
            make_qemu_image(&[
                ("VIOLET_INITFS_EXTRA", out.join("initfs-extra")),
                ("VIOLET_OPEN_EXTRA_APPS", root.join("stage1-apps")),
            ]);
        }
        PackageKind::Homeserver(cpn) => {
            let state = match env_nonempty("TEST_HOMESERVER_STATE") {
                Some(s) => PathBuf::from(s),
                None => root.join("build/tmp/test-homeserver"),
            };
            let out = root.join("build").join(cpn);
            mkdir_p(&out);
            mkdir_p(&out.join("initfs-extra/apps"));
            mkdir_p(&out.join("initfs-extra/etc/indigo"));
            cp(
                &release_bin(&root, "indigo-core"),
                &out.join("initfs-extra/apps/indigo-core"),
            );
            cp(
                &release_bin(&root, "indigo-net"),
                &out.join("initfs-extra/apps/indigo-net"),
            );
            let cfg = state.join("test-config.json");
            if !nonempty(&cfg) {
                eprintln!(
                    "missing {}; run cargo xtask homeserver start and cargo xtask homeserver test-config first",
                    lossy(&cfg)
                );
                exit(1);
            }
            let ca = state.join("ca.pem");
            if !nonempty(&ca) {
                eprintln!(
                    "missing {} (test CA); run cargo xtask homeserver start first",
                    lossy(&ca)
                );
                exit(1);
            }
            let dst = out.join("initfs-extra/etc/indigo/test-config.json");
            cp(&cfg, &dst);
            chmod(&dst, 0o600);
            cd_violet(&violet);
            apply_home_patch(&root);
            make_qemu_image(&[
                ("VIOLET_INITFS_EXTRA", out.join("initfs-extra")),
                ("VIOLET_OPEN_EXTRA_APPS", root.join("stage1-apps")),
                ("VIOLET_SSL_CERTS", ca),
            ]);
        }
        PackageKind::Stage3E2e => {
            let state = match env_nonempty("TEST_HOMESERVER_STATE") {
                Some(s) => PathBuf::from(s),
                None => root.join("build/tmp/test-homeserver"),
            };
            let out = root.join("build/e2e-image");
            let bin = root.join("target/aarch64-unknown-linux-musl/release");
            require_executable(&bin.join("indigo-core"), "stage3-e2e");
            require_executable(&bin.join("indigo-net"), "stage3-e2e");
            let cfg = state.join("test-config.json");
            if !nonempty(&cfg) {
                eprintln!(
                    "missing {}; run cargo xtask homeserver start and cargo xtask homeserver test-config",
                    lossy(&cfg)
                );
                exit(1);
            }
            let ca = state.join("ca.pem");
            if !nonempty(&ca) {
                eprintln!(
                    "missing {} (test CA); run cargo xtask homeserver start",
                    lossy(&ca)
                );
                exit(1);
            }
            let state = fs::canonicalize(&state).unwrap_or_else(|e| {
                eprintln!("cd: {}: {}", lossy(&state), os_reason(&e));
                exit(1)
            });
            let cfg = state.join("test-config.json");
            let ca = state.join("ca.pem");
            reset_dir_700(&out);
            mkdir_p(&out.join("initfs-extra/apps"));
            mkdir_p(&out.join("initfs-extra/etc/indigo"));
            cp(
                &bin.join("indigo-core"),
                &out.join("initfs-extra/apps/indigo-core"),
            );
            cp(
                &bin.join("indigo-net"),
                &out.join("initfs-extra/apps/indigo-net"),
            );
            let dst = out.join("initfs-extra/etc/indigo/test-config.json");
            cp(&cfg, &dst);
            chmod(&dst, 0o600);
            cd_violet(&violet);
            apply_home_patch(&root);
            let image = match env_nonempty("INDIGO_IMAGE_DIR") {
                Some(d) => PathBuf::from(d),
                None => env::current_dir()
                    .unwrap_or_else(|e| fail(&format!("getcwd: {e}")))
                    .join("build/sel4/qemu-aarch64"),
            };
            let violet_cwd = env::current_dir().unwrap_or_else(|e| fail(&format!("getcwd: {e}")));
            let make_path = PathBuf::from(violet_make_path());
            make_qemu_image(&[
                ("VIOLET_INITFS_EXTRA", out.join("initfs-extra")),
                ("VIOLET_OPEN_EXTRA_APPS", root.join("stage1-apps")),
                ("VIOLET_SSL_CERTS", ca),
                ("PATH", make_path),
            ]);
            write_provenance_or_exit(&root, "stage3-e2e", &image, &violet_cwd, Some(&state));
        }
        PackageKind::Stage3LiveIpc => {
            let out = root.join("build/live-ipc-image");
            let bin = root.join("target/aarch64-unknown-linux-musl/release");
            require_executable(&bin.join("indigo-core-live"), "stage3-live-ipc");
            require_executable(&bin.join("indigo-ui-live"), "stage3-live-ipc");
            require_executable(&bin.join("indigo-net"), "stage3-live-ipc");
            reset_dir_700(&out);
            mkdir_p(&out.join("initfs-extra/apps"));
            mkdir_p(&out.join("extra-apps/indigo-core"));
            mkdir_p(&out.join("extra-apps/indigo-ui"));
            mkdir_p(&out.join("extra-apps/indigo-net"));
            cp(
                &bin.join("indigo-core-live"),
                &out.join("initfs-extra/apps/indigo-core"),
            );
            cp(
                &bin.join("indigo-ui-live"),
                &out.join("initfs-extra/apps/indigo-ui"),
            );
            cp(
                &bin.join("indigo-net"),
                &out.join("initfs-extra/apps/indigo-net"),
            );
            for (app, src_dir) in [
                ("indigo-core", "stage3-live-apps/indigo-core"),
                ("indigo-ui", "stage3-live-apps/indigo-ui"),
                ("indigo-net", "stage1-apps/indigo-net"),
            ] {
                for file in ["app.txt", "manifest.txt"] {
                    cp(
                        &root.join(src_dir).join(file),
                        &out.join("extra-apps").join(app).join(file),
                    );
                }
            }
            cd_violet(&violet);
            apply_home_patch(&root);
            let image = match env_nonempty("INDIGO_IMAGE_DIR") {
                Some(d) => PathBuf::from(d),
                None => env::current_dir()
                    .unwrap_or_else(|e| fail(&format!("getcwd: {e}")))
                    .join("build/sel4/qemu-aarch64"),
            };
            let violet_cwd = env::current_dir().unwrap_or_else(|e| fail(&format!("getcwd: {e}")));
            let make_path = PathBuf::from(violet_make_path());
            make_qemu_image(&[
                ("VIOLET_INITFS_EXTRA", out.join("initfs-extra")),
                ("VIOLET_OPEN_EXTRA_APPS", out.join("extra-apps")),
                ("PATH", make_path),
            ]);
            write_provenance_or_exit(&root, "stage3-live-ipc", &image, &violet_cwd, None);
        }
    }
}

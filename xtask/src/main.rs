//! Repository task runner: `cargo xtask build|package <stage>`,
//! `cargo xtask <probe|stage1|stage2-cp1..cp4> [image-dir]` (QEMU guest
//! runners, legacy alias `cargo xtask run <kind> [image-dir]`) and
//! `cargo xtask homeserver start|stop|prepare|make-certs|tls-proxy|register|
//! check|probe|test-config|cp3-protocol|cp4-verify ...`.
//!
//! `build` reproduces scripts/build-*-aarch64.sh: the same relro_seal.rs
//! compilation, the same NDK clang / llvm-ar / rust-lld environment and
//! RUSTFLAGS link recipe, and the same cargo invocation, with the per-stage
//! differences held in the STAGES table. The shell scripts are kept alongside
//! so both builds can be compared byte for byte.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

mod check;
mod cp3;
mod cp4;
mod fsutil;
mod homeserver;
mod package;
mod pidfile;
mod prepare;
mod probe;
mod register;
mod runner;
mod stage_scripts;
mod start;
mod testconfig;
mod tlshttp;
mod tlsproxy;

const TARGET: &str = "aarch64-unknown-linux-musl";

const USAGE: &str = "usage: cargo xtask build <probe|stage1|cp1|cp2|cp3|cp4>\n       cargo xtask package <probe|stage1|cp2|cp3|cp4>\n       cargo xtask <probe|stage1|stage2-cp1|stage2-cp2|stage2-cp3|stage2-cp4> [image-dir]\n       cargo xtask run <probe|stage1|cp1|cp2|cp3|cp4> [image-dir]\n       cargo xtask homeserver start [options]\n       cargo xtask homeserver stop [--state-dir DIR] [--purge]\n       cargo xtask homeserver prepare|make-certs|tls-proxy|register|check|probe|test-config|cp3-protocol|cp4-verify ...";

/// Per-stage differences between the six scripts/build-*-aarch64.sh.
struct Stage {
    name: &'static str,
    script: &'static str,
    /// Default VioletOS tree when VIOLETOS_DIR is unset or empty, relative to ROOT.
    default_violet: &'static str,
    /// Whether the script looks up the musl sysroot and passes it in CFLAGS.
    musl_sysroot: bool,
    bins: &'static [&'static str],
    /// Value of --features; None means no --features flag.
    features: Option<&'static str>,
}

const STAGES: &[Stage] = &[
    Stage {
        name: "probe",
        script: "scripts/build-probe-aarch64.sh",
        default_violet: "violetos",
        musl_sysroot: false,
        bins: &["indigo-probe"],
        features: None,
    },
    Stage {
        name: "stage1",
        script: "scripts/build-stage1-aarch64.sh",
        default_violet: "../violetos-indigo-base",
        musl_sysroot: true,
        bins: &["indigo-core", "indigo-net"],
        features: Some("indigo-net/violetos-standin,indigo-core/stage1-proof,indigo-net/stage1-proof"),
    },
    Stage {
        name: "cp1",
        script: "scripts/build-stage2-cp1-aarch64.sh",
        default_violet: "../violetos-indigo-base",
        musl_sysroot: true,
        bins: &["indigo-core", "indigo-net"],
        features: Some("indigo-net/violetos-standin,indigo-core/cp1-proof,indigo-net/cp1-proof"),
    },
    Stage {
        name: "cp2",
        script: "scripts/build-stage2-cp2-aarch64.sh",
        default_violet: "../violetos-indigo-base",
        musl_sysroot: true,
        bins: &["indigo-core", "indigo-net"],
        features: Some("indigo-net/violetos-standin"),
    },
    Stage {
        name: "cp3",
        script: "scripts/build-stage2-cp3-aarch64.sh",
        default_violet: "../violetos-indigo-base",
        musl_sysroot: true,
        bins: &["indigo-core", "indigo-net"],
        features: Some(
            "indigo-net/violetos-standin,indigo-core/cp3-proof,indigo-net/cp3-proof,indigo-core/test-homeserver,indigo-net/test-homeserver",
        ),
    },
    Stage {
        name: "cp4",
        script: "scripts/build-stage2-cp4-aarch64.sh",
        default_violet: "../violetos-indigo-base",
        musl_sysroot: true,
        bins: &["indigo-core", "indigo-net"],
        features: Some(
            "indigo-net/violetos-standin,indigo-core/cp4-proof,indigo-net/cp3-proof,indigo-net/cp4-proof,indigo-core/test-homeserver,indigo-net/test-homeserver",
        ),
    },
];

pub(crate) fn fail(msg: &str) -> ! {
    eprintln!("xtask: {msg}");
    exit(1)
}

/// ${VAR:-default}: unset or empty counts as unset.
pub(crate) fn env_nonempty(name: &str) -> Option<OsString> {
    env::var_os(name).filter(|v| !v.is_empty())
}

/// Output of `rustc --print sysroot` with trailing newlines removed, as $(...) does.
fn rustc_sysroot() -> PathBuf {
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .unwrap_or_else(|e| fail(&format!("cannot run rustc: {e}")));
    if !out.status.success() {
        fail("rustc --print sysroot failed");
    }
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    while s.ends_with('\n') {
        s.pop();
    }
    PathBuf::from(s)
}

fn run(cmd: &mut Command, what: &str) {
    let status = cmd
        .status()
        .unwrap_or_else(|e| fail(&format!("cannot run {what}: {e}")));
    if !status.success() {
        exit(status.code().unwrap_or(1));
    }
}

/// Expands `<base>/build/cas/musl/*/sysroot` the way bash does: matching
/// directories, sorted, and nothing when there is no match.
fn musl_cas_candidates(base: &Path) -> Vec<PathBuf> {
    let dir = base.join("build/cas/musl");
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path().join("sysroot");
            if p.is_dir() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Same lookup order as the stage1/stage2 scripts.
fn find_musl_sysroot(root: &Path, violet: &Path) -> PathBuf {
    if let Some(m) = env_nonempty("MUSL_SYSROOT") {
        return PathBuf::from(m);
    }
    let mut candidates = musl_cas_candidates(violet);
    candidates.push(root.join("../indigo-agent-b/musl-sysroot"));
    candidates.extend(musl_cas_candidates(&root.join("../violetos-indigo-base")));
    for c in candidates {
        if c.join("include").is_dir() && c.join("lib/libc.a").is_file() {
            return c;
        }
    }
    eprintln!("no musl sysroot found (set MUSL_SYSROOT)");
    exit(1)
}

fn build(stage: &Stage) {
    // ROOT="$(cd "$(dirname "$0")/.." && pwd)": the workspace root.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .unwrap_or_else(|| fail("xtask crate has no parent directory"))
        .to_path_buf();
    let root = fs::canonicalize(&root).unwrap_or(root);

    let violet = match env_nonempty("VIOLETOS_DIR") {
        Some(v) => PathBuf::from(v),
        None => root.join(stage.default_violet),
    };
    let home = env::var_os("HOME").unwrap_or_default();
    let ndk_home = env_nonempty("ANDROID_NDK_HOME").unwrap_or_else(|| {
        let mut p = PathBuf::from(&home);
        p.push("Library/Android/sdk/ndk/28.2.13676358");
        p.into_os_string()
    });
    let ndk_bin = Path::new(&ndk_home).join("toolchains/llvm/prebuilt/darwin-x86_64/bin");

    let sys = rustc_sysroot();
    let crt = sys.join("lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained");
    let lld = sys.join("lib/rustlib/aarch64-apple-darwin/bin/rust-lld");

    let build_dir = root.join("build");
    fsutil::create_dir_all_700(&build_dir).unwrap_or_else(|e| fail(&format!("mkdir build: {e}")));
    let seal = build_dir.join("relro-seal.o");

    run(
        Command::new("rustc")
            .args(["--edition=2021", "--crate-type=lib", "--emit=obj"])
            .args(["-C", "opt-level=2", "-C", "panic=abort"])
            .args(["-C", "relocation-model=pic", "-C", "codegen-units=1"])
            .args(["--target", TARGET])
            .args([
                "-C",
                "target-cpu=cortex-a53",
                "-C",
                "target-feature=-outline-atomics",
            ])
            .arg(violet.join("tools/relro_seal.rs"))
            .arg("-o")
            .arg(&seal),
        "rustc",
    );

    let cflags = if stage.musl_sysroot {
        let musl = find_musl_sysroot(&root, &violet);
        let musl = musl.to_string_lossy();
        format!(
            "--target=aarch64-linux-musl --sysroot={musl} -isystem {musl}/include -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics"
        )
    } else {
        "--target=aarch64-linux-musl -march=armv8-a -mcpu=cortex-a53 -mno-outline-atomics"
            .to_string()
    };

    let crt_s = crt.to_string_lossy();
    let violet_s = violet.to_string_lossy();
    let seal_s = seal.to_string_lossy();
    let rustflags = format!(
        "-C linker-flavor=ld.lld -C target-cpu=cortex-a53 -C target-feature=-outline-atomics -C relocation-model=pic -C link-self-contained=no -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-static -C link-arg=-z -C link-arg=text -C link-arg=-z -C link-arg=relro -C link-arg={crt_s}/rcrt1.o -C link-arg={crt_s}/crti.o -C link-arg={crt_s}/crtbeginS.o -C link-arg=-L{crt_s} -C link-arg={seal_s} -C link-arg={crt_s}/crtendS.o -C link-arg={crt_s}/crtn.o -C link-arg=-T{violet_s}/tools/no-unwind.ld"
    );

    let mut cargo = Command::new("cargo");
    cargo
        .current_dir(&root)
        .env("CC_aarch64_unknown_linux_musl", ndk_bin.join("clang"))
        .env("AR_aarch64_unknown_linux_musl", ndk_bin.join("llvm-ar"))
        .env("CFLAGS_aarch64_unknown_linux_musl", cflags)
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", &lld)
        .env("RUSTFLAGS", rustflags)
        .args(["build", "--release", "--locked", "--target", TARGET]);
    for b in stage.bins {
        cargo.args(["--bin", b]);
    }
    if let Some(f) = stage.features {
        cargo.args(["--features", f]);
    }
    run(&mut cargo, "cargo");
    let _ = stage.script;
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(first) = args.first() {
        if runner::is_command(first) {
            runner::run_cli(&args);
        }
    }
    match args.as_slice() {
        [cmd, stage] if cmd == "package" => package::package(stage),
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "stop" => {
            homeserver::homeserver_stop(rest)
        }
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "tls-proxy" => {
            tlsproxy::tls_proxy(rest)
        }
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "check" => check::check(rest),
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "register" => {
            register::register(rest)
        }
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "make-certs" => {
            prepare::make_certs(rest)
        }
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "prepare" => prepare::prepare(rest),
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "start" => {
            start::homeserver_start(rest)
        }
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "test-config" => {
            testconfig::test_config(rest)
        }
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "probe" => probe::probe(rest),
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "cp3-protocol" => {
            cp3::cp3_protocol(rest)
        }
        [cmd, sub, rest @ ..] if cmd == "homeserver" && sub == "cp4-verify" => {
            cp4::cp4_verify(rest)
        }
        [cmd, stage] if cmd == "build" => match STAGES.iter().find(|s| s.name == stage) {
            Some(s) => build(s),
            None => {
                eprintln!("xtask: unknown stage '{stage}'");
                eprintln!("{USAGE}");
                exit(2);
            }
        },
        _ => {
            eprintln!("{USAGE}");
            exit(2);
        }
    }
}

pub(crate) fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .unwrap_or_else(|| fail("xtask crate has no parent directory"))
        .to_path_buf();
    fs::canonicalize(&root).unwrap_or(root)
}

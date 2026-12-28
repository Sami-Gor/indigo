use std::process::Command;

fn xtask(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .output()
        .expect("run xtask")
}

#[test]
fn provenance_help_prints_usage_and_exits_zero() {
    for args in [
        &["provenance", "--help"][..],
        &["provenance", "-h"][..],
        &["provenance", "help"][..],
        &["provenance", "write", "--help"][..],
    ] {
        let out = xtask(args);
        assert!(
            out.status.success(),
            "args {args:?} exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("usage: cargo xtask provenance <write|verify|check> --kind"),
            "args {args:?} stdout: {stdout}"
        );
        assert!(
            !stdout.contains("unknown provenance subcommand"),
            "args {args:?} stdout: {stdout}"
        );
    }
}

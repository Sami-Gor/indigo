#!/usr/bin/env python3
"""Provenance stamps for Indigo-built VioletOS QEMU images.

The Stage 3 E2E and live-IPC package scripts write a JSON stamp next to the
built image (``indigo-image-provenance.json``). The journey runners verify the
stamp before reusing an existing ``initfs.cpio`` and rebuild it when the source
commit, build inputs, VioletOS tree, or image artifacts no longer match.

Only commit/tree ids, relative input labels and SHA-256 digests are recorded;
no absolute host paths, credentials, tokens or secret contents are stored.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

STAMP_NAME = "indigo-image-provenance.json"
SCHEMA = 1
KINDS = ("stage3-e2e", "stage3-live-ipc")


class ProvenanceError(RuntimeError):
    pass


def _sha256_bytes(data):
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def _sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _git(cwd, args, binary=False):
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ProvenanceError("git " + " ".join(args) + " failed")
    if binary:
        return proc.stdout
    return proc.stdout.decode("utf-8", errors="strict").strip()


def _source_identity(repo, violet):
    repo = Path(repo)
    violet = Path(violet)
    if not (repo / ".git").exists() and not _is_git_worktree(repo):
        raise ProvenanceError("repo is not a git worktree")
    if not _is_git_worktree(violet):
        raise ProvenanceError("VioletOS directory is not a git worktree")
    return {
        "indigo_commit": _git(repo, ["rev-parse", "HEAD"]),
        "indigo_tree": _git(repo, ["rev-parse", "HEAD^{tree}"]),
        "indigo_diff_sha256": _sha256_bytes(
            _git(repo, ["diff", "--binary", "HEAD", "--"], binary=True)
        ),
        "violetos_commit": _git(violet, ["rev-parse", "HEAD"]),
        "violetos_tree": _git(violet, ["rev-parse", "HEAD^{tree}"]),
        "violetos_diff_sha256": _sha256_bytes(
            _git(violet, ["diff", "--binary", "HEAD", "--"], binary=True)
        ),
    }


def _is_git_worktree(path):
    try:
        return (
            _git(path, ["rev-parse", "--is-inside-work-tree"]) == "true"
        )
    except ProvenanceError:
        return False


def _dir_files(base, label_prefix):
    out = []
    if base.is_dir():
        for p in sorted(base.rglob("*")):
            if p.is_file():
                out.append((label_prefix + p.relative_to(base).as_posix(), p))
    return out


def _build_inputs(repo, kind, state):
    repo = Path(repo)
    if kind not in KINDS:
        raise ProvenanceError(f"unknown image kind: {kind}")
    items = [
        ("repo/violetos-pin.txt", repo / "violetos-pin.txt"),
        ("repo/patches/violetos-test-stage1.patch", repo / "patches/violetos-test-stage1.patch"),
        ("repo/tools/image_provenance.py", repo / "tools/image_provenance.py"),
    ]
    if kind == "stage3-e2e":
        items += [
            ("repo/scripts/build-stage3-e2e-aarch64.sh", repo / "scripts/build-stage3-e2e-aarch64.sh"),
            ("repo/scripts/package-stage3-e2e-aarch64.sh", repo / "scripts/package-stage3-e2e-aarch64.sh"),
        ]
        items += _dir_files(repo / "stage1-apps", "repo/stage1-apps/")
        binaries = ["indigo-core", "indigo-net"]
        if state is None:
            raise ProvenanceError("state directory is required for stage3-e2e provenance")
        state = Path(state)
        for name in ("test-config.json", "ca.pem"):
            items.append((f"state/{name}", state / name))
    else:
        items += [
            ("repo/scripts/build-stage3-live-ipc-aarch64.sh", repo / "scripts/build-stage3-live-ipc-aarch64.sh"),
            ("repo/scripts/package-stage3-live-ipc-aarch64.sh", repo / "scripts/package-stage3-live-ipc-aarch64.sh"),
        ]
        items += _dir_files(repo / "stage1-apps", "repo/stage1-apps/")
        items += _dir_files(repo / "stage3-live-apps", "repo/stage3-live-apps/")
        binaries = ["indigo-core-live", "indigo-ui-live", "indigo-net"]

    rel_bin = Path("target/aarch64-unknown-linux-musl/release")
    for name in binaries:
        items.append((f"target/aarch64-unknown-linux-musl/release/{name}", repo / rel_bin / name))

    hashed = []
    for label, path in items:
        if not path.is_file():
            raise ProvenanceError(f"missing build input: {label}")
        hashed.append([label, _sha256_file(path)])
    hashed.sort(key=lambda pair: pair[0])
    return hashed


def _artifact_hashes(image):
    image = Path(image)
    artifacts = {}
    for name in ("initfs.cpio", "qemu64.json", "qemu64.bin"):
        path = image / name
        if not path.is_file():
            raise ProvenanceError(f"missing image artifact: {name}")
        artifacts[name] = _sha256_file(path)
    return artifacts


def compute_stamp(repo, kind, image, violet, state=None):
    """Compute the deterministic provenance stamp for the current inputs and image."""
    repo = Path(repo)
    violet = Path(violet)
    image = Path(image)
    pin_path = repo / "violetos-pin.txt"
    if not pin_path.is_file():
        raise ProvenanceError("missing build input: violetos-pin.txt")
    inputs = _build_inputs(repo, kind, state)
    stamp = {
        "schema": SCHEMA,
        "kind": kind,
        "violetos_pin": pin_path.read_text(encoding="utf-8").strip(),
        "build_inputs_sha256": _sha256_bytes(
            json.dumps(inputs, separators=(",", ":")).encode("utf-8")
        ),
        "inputs": inputs,
        "artifacts": _artifact_hashes(image),
    }
    stamp.update(_source_identity(repo, violet))
    return stamp


def write_stamp(repo, kind, image, violet, state=None):
    image = Path(image)
    stamp = compute_stamp(repo, kind, image, violet, state=state)
    if not image.is_dir():
        raise ProvenanceError("image directory does not exist")
    dest = image / STAMP_NAME
    tmp = image / (STAMP_NAME + ".tmp")
    tmp.write_text(json.dumps(stamp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, dest)
    return stamp


def read_stamp(image):
    path = Path(image) / STAMP_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def check_stamp(repo, kind, image, violet, state=None):
    """Return (ok, static_reason, existing_stamp). Never prints secret data."""
    existing = read_stamp(image)
    if existing is None:
        return False, "missing or unreadable provenance stamp", None
    try:
        expected = compute_stamp(repo, kind, image, violet, state=state)
    except ProvenanceError as exc:
        return False, str(exc), existing
    if existing == expected:
        return True, "", existing
    keys = sorted(set(existing) | set(expected))
    changed = [k for k in keys if existing.get(k) != expected.get(k)]
    return False, "provenance mismatch: " + ",".join(changed), existing


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for cmd in ("write", "check"):
        p = sub.add_parser(cmd)
        p.add_argument("--kind", required=True, choices=KINDS)
        p.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
        p.add_argument("--violet", required=True)
        p.add_argument("--image", required=True)
        p.add_argument("--state")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "write":
            stamp = write_stamp(args.repo, args.kind, args.image, args.violet, state=args.state)
            print(
                "image-provenance: wrote kind={kind} indigo_commit={indigo_commit} "
                "violetos_commit={violetos_commit} inputs_sha256={build_inputs_sha256}".format(**stamp)
            )
            return 0
        ok, reason, stamp = check_stamp(
            args.repo, args.kind, args.image, args.violet, state=args.state
        )
        if not ok:
            print(f"image-provenance: stale image: {reason}", file=sys.stderr)
            return 1
        print(
            "image-provenance: ok kind={kind} indigo_commit={indigo_commit} "
            "violetos_commit={violetos_commit} inputs_sha256={build_inputs_sha256}".format(**stamp)
        )
        return 0
    except ProvenanceError as exc:
        print(f"image-provenance: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

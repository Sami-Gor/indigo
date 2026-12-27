# syntax=docker/dockerfile:1.19.0@sha256:b6afd42430b15f2d2a4c5a02b919e98a525b785b1aaff16747d2f623364e39b6
#
# Indigo Stage 1/2 build environment: pinned Rust 1.98.1 with the
# aarch64-unknown-linux-musl target, the same pinned LLVM/clang 18.1.8 C tools
# as the macOS build (scripts/ci/build-stage1-reproducible.sh), and the pinned
# VioletOS tool sources (relro_seal.rs, no-unwind.ld).
#
# Build (on an arm64 host or with buildx --platform linux/arm64). The named
# build context "violetos" supplies the two pinned VioletOS files, and the
# named build context "musl-sysroot" supplies the pinned VioletOS musl sysroot
# (CAS entry 515613f01a3ec66b), required since Stage 2 CP2 made bundled SQLite
# unconditional:
#   docker build --build-context violetos=/path/to/violetos-at-pin \
#     --build-context musl-sysroot=$HOME/violetos-agent-d/build/cas/musl/515613f01a3ec66b/sysroot \
#     -t indigo-build-env:1.98.1 .
# ($HOME/indigo-agent-b/musl-sysroot is an identical copy of that sysroot.)
#
# Build Stage 1 inside the container; artifacts are left in /src/indigo/target
# (copy them out with docker cp or a bind mount of target/):
#   docker run --rm indigo-build-env:1.98.1 \
#     bash scripts/ci/build-stage1-in-container.sh
#
# See docs/ci-reproducibility.md for what is and is not bit-reproducible.

# ubuntu:24.04 arm64/amd64 multi-arch index digest (pinned 2026-12-22). The
# apt packages are NOT snapshot-pinned; see docs/ci-reproducibility.md.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ARG DEBIAN_FRONTEND=noninteractive
ARG RUST_VERSION=1.98.1
# SHA-256 of https://sh.rustup.rs (rustup-init.sh) fetched 2026-12-27.
ARG RUSTUP_INIT_SHA256=ebecdaf415e016c8f33721c5f8fddcd6bfb50e35a571113ff581baa9de4283a1
# SHA-256 of the two VioletOS files the Stage 1 build reads, at violetos-pin.txt
# (23da419e3160384100f50df33b4c36ab7ba1661a). The named build context
# "violetos" must point at a VioletOS checkout at that commit:
#   docker build --build-context violetos=/path/to/violetos \
#     -t indigo-build-env:1.98.1 .
# (The pin is a local branch commit on the reference worktree, not advertised
# by the public Immortal-Protocols/VioletOS remote, so a git clone cannot
# fetch it; see docs/ci-reproducibility.md.)
ARG RELRO_SEAL_SHA256=977f5b2118165b2a11363f8cc672ec931fe460fceb680fa78f6c99d6cceb62d1
ARG NO_UNWIND_LD_SHA256=0bafd50e3014c0d4a091fb79aec7a01553af9c66236a4a6f401d82bcf702a87c

# C compiler for ring: upstream LLVM/clang 18.1.8 (same version as Homebrew
# llvm@18 on macOS). See docs/ci-reproducibility.md.
ARG LLVM_VERSION=18.1.8
ARG LLVM_TARBALL=clang+llvm-18.1.8-aarch64-linux-gnu.tar.xz
ARG LLVM_TARBALL_SHA256=dcaa1bebbfbb86953fdfbdc7f938800229f75ad26c5c9375ef242edad737d999

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/opt/llvm-18.1.8/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    VIOLETOS_DIR=/opt/violetos \
    RUST_VERSION=${RUST_VERSION}

# Toolchain for the Indigo build:
#   - build-essential, ca-certificates, curl, git, xz-utils: Cargo/rustup/pin
#     fetch + unpacking the pinned LLVM tarball.
#   - python3/python3-venv: only needed for the VioletOS QEMU harness behind
#     cargo xtask probe/stage1/stage2-cp* / tests.
#   - qemu-system-arm: guest QEMU test runs.
# The C compiler/archiver are the pinned upstream LLVM 18.1.8 binaries below,
# not Ubuntu's clang-18 (18.1.3), so macOS and the container use one version.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      git \
      pkg-config \
      xz-utils \
      python3 \
      python3-venv \
      qemu-system-arm \
 && rm -rf /var/lib/apt/lists/*

# Pinned LLVM/clang 18.1.8 for ring's C and pregenerated asm (same version as
# Homebrew llvm@18 on macOS). Only clang, llvm-ar and clang's resource include
# directory are kept; the 1 GB tarball is deleted in the same layer. Unlike
# Ubuntu's clang-18 (18.1.3), this matches the macOS compiler version exactly.
RUN set -eux; \
    curl -fL --retry 3 -o /tmp/llvm.tar.xz \
      "https://github.com/llvm/llvm-project/releases/download/llvmorg-${LLVM_VERSION}/${LLVM_TARBALL}"; \
    echo "${LLVM_TARBALL_SHA256}  /tmp/llvm.tar.xz" | sha256sum -c -; \
    mkdir -p /opt/llvm-18.1.8; \
    tar -xJf /tmp/llvm.tar.xz -C /opt/llvm-18.1.8 --strip-components=1 \
      --wildcards '*/bin/clang' '*/bin/clang-18' '*/bin/llvm-ar' \
      '*/lib/clang/18/include/*'; \
    rm -f /tmp/llvm.tar.xz; \
    test -f /opt/llvm-18.1.8/lib/clang/18/include/stddef.h; \
    /opt/llvm-18.1.8/bin/clang --version; \
    /opt/llvm-18.1.8/bin/llvm-ar --version | head -n 2

# Exact Rust toolchain + the two targets declared in rust-toolchain.toml.
# --profile minimal keeps rustdoc/clippy out; the exact version, not a channel.
RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o /tmp/rustup-init.sh \
 && echo "${RUSTUP_INIT_SHA256}  /tmp/rustup-init.sh" | sha256sum -c - \
 && sh /tmp/rustup-init.sh -y --no-modify-path --profile minimal --default-toolchain none \
 && rustup toolchain install "${RUST_VERSION}" --profile minimal \
      --target aarch64-unknown-linux-musl \
      --target aarch64-unknown-none \
 && rustup default "${RUST_VERSION}" \
 && rm -f /tmp/rustup-init.sh \
 && rustc --version \
 && cargo --version

# Pinned VioletOS reference sources needed by the Stage 1 build: only
# tools/relro_seal.rs and tools/no-unwind.ld are read by the build wrapper.
# They come from the named build context "violetos" and are pinned by hash.
RUN mkdir -p /opt/violetos/tools
COPY --from=violetos tools/relro_seal.rs tools/no-unwind.ld /opt/violetos/tools/
RUN printf '%s  %s\n' \
      "${RELRO_SEAL_SHA256}" /opt/violetos/tools/relro_seal.rs \
      "${NO_UNWIND_LD_SHA256}" /opt/violetos/tools/no-unwind.ld \
    | (cd / && sha256sum -c -)

# Pinned VioletOS musl 1.2.5 sysroot (headers used by bundled SQLite and
# blake3 C sources). Supplied by the named build context "musl-sysroot",
# which must point at the sysroot directory itself (containing include/ and
# lib/). Pinned by the SHA-256 of lib/libc.a and by a tree hash: SHA-256 over
# the sorted "<sha256>  <path>" lines of every regular file (same check as
# scripts/ci/musl-sysroot-env.sh).
ARG MUSL_LIBC_SHA256=4ec14de617a569ebc6a9c3865bc5514c88ccc86b1e2238fb4db45960fd2db8a8
ARG MUSL_SYSROOT_TREE_SHA256=24d0caf051a0615f0938866a2dc816babf0816aef6198f75205295968dafcbe0
COPY --from=musl-sysroot / /opt/musl-sysroot/
RUN set -eu; \
    echo "${MUSL_LIBC_SHA256}  /opt/musl-sysroot/lib/libc.a" | sha256sum -c -; \
    tree="$(cd /opt/musl-sysroot && find . -type f | LC_ALL=C sort | while IFS= read -r f; do \
      printf '%s  %s\n' "$(sha256sum "$f" | awk '{print $1}')" "$f"; done | sha256sum | awk '{print $1}')"; \
    echo "musl sysroot tree sha256: $tree"; \
    [ "$tree" = "${MUSL_SYSROOT_TREE_SHA256}" ] || { echo "musl sysroot tree hash mismatch" >&2; exit 1; }; \
    chmod -R a+rX /opt/musl-sysroot
ENV MUSL_SYSROOT=/opt/musl-sysroot

WORKDIR /src/indigo
COPY . .

CMD ["bash", "scripts/ci/build-stage1-in-container.sh"]

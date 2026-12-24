#!/usr/bin/env bash
# Prove indigo-core cannot open a network socket.
#
# Dependency layer:
#   `cargo tree -p indigo-core --edges normal` must not pull in any forbidden
#   network crate, and tokio must not have its "net" feature enabled.
# Source layer:
#   indigo-core/src (library) is scanned for socket/network patterns with zero
#   exceptions. The binary indigo-core/src/bin/indigo-core.rs is scanned with
#   the same patterns, but the five deliberate fail-closed denial probes are
#   pinned by exact first/last line content (PINS below) and only those five
#   line ranges (plus the five exact `use std::net::...` probe import lines)
#   are permitted. Any socket pattern outside them fails.
#
# A clean run prints "core offline: ok"; violations print file:line and exit
# non-zero.
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"

fail=0

# ---------------------------------------------------------------------------
# Dependency layer
# ---------------------------------------------------------------------------
tree_out="$(cargo tree --locked -p indigo-core --edges normal 2>&1)" || {
    echo "core offline: cargo tree failed:" >&2
    printf '%s\n' "$tree_out" >&2
    exit 1
}

# Crate names in `cargo tree` output: strip the tree drawing prefix, then keep
# the first field of lines shaped `<name> v<version>`.
dep_names="$(printf '%s\n' "$tree_out" \
    | sed -E 's/^[^A-Za-z0-9_.-]+//' \
    | awk 'NF >= 2 && $2 ~ /^v[0-9]/ { print $1 }' \
    | sort -u)"

forbidden_deps='^(reqwest|hyper|curl|ureq|socket2|mio|quinn|hickory|trust-dns|tungstenite|tokio-tungstenite)(-[a-z0-9._-]+)?$'
bad_deps="$(printf '%s\n' "$dep_names" | grep -E "$forbidden_deps" || true)"
if [ -n "$bad_deps" ]; then
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        echo "core offline: FAIL forbidden network dependency in indigo-core: $name"
        fail=1
    done <<< "$bad_deps"
fi

tokio_features="$(cargo tree --locked -p indigo-core --edges normal -e features -i tokio 2>&1)" || {
    echo "core offline: cargo tree (tokio features) failed:" >&2
    printf '%s\n' "$tokio_features" >&2
    exit 1
}
if printf '%s\n' "$tokio_features" | grep -Fq 'tokio feature "net"'; then
    echo 'core offline: FAIL tokio "net" feature is enabled for indigo-core'
    fail=1
fi

# ---------------------------------------------------------------------------
# Source layer: library files (zero exceptions)
# ---------------------------------------------------------------------------
scan_library() {
    local file="$1" report
    if ! report="$(awk -v file="$file" '
        BEGIN {
            pat = "std::net::|TcpStream|UdpSocket|TcpListener|SocketAddr|getaddrinfo|libc::socket|connect\\(|connect_timeout|::connect"
        }
        $0 ~ pat {
            printf "%s:%d: forbidden network pattern: %s\n", file, FNR, $0
            bad = 1
        }
        END { exit bad ? 1 : 0 }
    ' "$file")"; then
        printf '%s\n' "$report"
        fail=1
    fi
}

while IFS= read -r f; do
    [ -n "$f" ] || continue
    scan_library "$f"
done < <(find indigo-core/src -type f -name '*.rs' ! -path 'indigo-core/src/bin/*' | sort)

# ---------------------------------------------------------------------------
# Source layer: binary with the five pinned denial-probe blocks
# ---------------------------------------------------------------------------
scan_binary() {
    local file="$1" report
    if ! report="$(awk -v file="$file" '
        BEGIN {
            pat = "std::net::|TcpStream|UdpSocket|TcpListener|SocketAddr|getaddrinfo|libc::socket|connect\\(|connect_timeout|::connect"
            # Exact first line of each denial-probe block (five occurrences).
            block_start = "        let tcp_errno = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 443)), Duration::from_millis(200)) {"
            # Exact last line of each denial-probe block (the network_denied log).
            block_end = "            \"indigo-core: network_denied=true tcp_errno={tcp_errno} udp_errno={udp_errno} tcp6_errno={tcp6_errno} udp6_errno={udp6_errno} expected=EACCES\""
            # Exact `use std::net::...` import line each probe block depends on.
            probe_import = "    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};"
            want = 5
        }
        { line[FNR] = $0 }
        END {
            pin_bad = 0

            # The pins are exact and closed: there must be exactly five of each
            # anchor line, no more and no fewer.
            starts = 0; ends = 0; imports = 0
            for (i = 1; i <= NR; i++) {
                if (line[i] == block_start) starts++
                if (line[i] == block_end) ends++
                if (line[i] == probe_import) imports++
            }
            if (starts != want) {
                printf "%s: pin error: expected %d denial-probe start lines, found %d\n", file, want, starts
                pin_bad = 1
            }
            if (ends != want) {
                printf "%s: pin error: expected %d denial-probe end lines, found %d\n", file, want, ends
                pin_bad = 1
            }
            if (imports != want) {
                printf "%s: pin error: expected %d denial-probe import lines, found %d\n", file, want, imports
                pin_bad = 1
            }

            # Pair the five start/end lines in file order into allowed ranges.
            if (!pin_bad) {
                cursor = 1
                for (b = 1; b <= want; b++) {
                    s = 0
                    for (i = cursor; i <= NR; i++) if (line[i] == block_start) { s = i; break }
                    if (s == 0) {
                        printf "%s: pin error: denial-probe block %d start not found\n", file, b
                        pin_bad = 1
                        break
                    }
                    e = 0
                    for (i = s; i <= NR; i++) if (line[i] == block_end) { e = i; break }
                    if (e == 0) {
                        printf "%s: pin error: denial-probe block %d end not found\n", file, b
                        pin_bad = 1
                        break
                    }
                    for (i = s; i <= e; i++) allowed[i] = 1
                    cursor = e + 1
                }
            }

            bad = pin_bad
            if (!pin_bad) {
                for (i = 1; i <= NR; i++) {
                    if (line[i] !~ pat) continue
                    if (allowed[i]) continue
                    if (line[i] == probe_import) continue
                    printf "%s:%d: forbidden network pattern: %s\n", file, i, line[i]
                    bad = 1
                }
            }
            exit bad ? 1 : 0
        }
    ' "$file")"; then
        printf '%s\n' "$report"
        fail=1
    fi
}

scan_binary indigo-core/src/bin/indigo-core.rs

# Every other binary source under indigo-core/src/bin is scanned with the same
# zero-exception library rules (the e2e-proof journey app has no network API).
while IFS= read -r f; do
    [ -n "$f" ] || continue
    scan_library "$f"
done < <(find indigo-core/src/bin -type f -name '*.rs' ! -path 'indigo-core/src/bin/indigo-core.rs' | sort)

if [ "$fail" -ne 0 ]; then
    echo "core offline: FAIL"
    exit 1
fi

echo "core offline: ok"

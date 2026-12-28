#!/usr/bin/env bash
set -euo pipefail

mode="${1:-staged}"
base="${2:-}"
fail=0

# Absolute user-home paths only: require a boundary before the leading slash
# so repository source paths like apps/open/home/src are not false positives.
path_re='(^|[^A-Za-z0-9._/-])/(Users|home)/[^/[:space:]]+|[A-Za-z]:\\Users\\[^\\[:space:]]+'
# Embedded host paths inside binaries (strings output): same boundary rule
# before the leading slash, plus the macOS private-var temp root and the
# Windows user-profile path. `[/]` keeps this file from matching itself.
bin_path_re='(^|[^A-Za-z0-9._/-])/(Users|home)/[^/[:space:]]+/|(^|[^A-Za-z0-9._/-])/private/var[/]|[A-Za-z]:\\Users\\'
secret_re='(-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY|BEGIN (ENCRYPTED )?PRIVATE KEY($|[[:space:]])|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-|sk-[A-Za-z0-9]{20,})'
name_re='(^|/)(\.env(\.[A-Za-z0-9_.-]+)?|.*\.pem|.*\.key|id_rsa(\.[A-Za-z0-9]+)?|id_ed25519(\.[A-Za-z0-9]+)?|credentials|secrets?|tokens?|\.npmrc|\.pypirc|\.netrc)$'
binary_re="$secret_re|$path_re|$bin_path_re"

# Scan NUL-stripped content so UTF-16 (LE/BE) text and files git treats as
# binary (skipped by `git grep -I`) are also checked for secrets and home
# paths. Only the filename is reported; binary content is never dumped.
scan_normalized_path() {
  local f="$1"
  if tr -d '\000' < "$f" | LC_ALL=C grep -aE "$binary_re" >/dev/null; then
    echo "$f: secret or home-path match in binary/UTF-16 content"
    fail=1
  fi
}

scan_normalized_blob() {
  local spec="$1" label="$2"
  if git cat-file blob "$spec" | tr -d '\000' | LC_ALL=C grep -aE "$binary_re" >/dev/null; then
    echo "$label: secret or home-path match in binary/UTF-16 content"
    fail=1
  fi
}

scan_tree() {
  echo "== absolute home paths =="
  git grep -nEI "$path_re" -- . || true
  if git grep -qEI "$path_re" -- .; then fail=1; fi

  echo "== secret-shaped strings =="
  git grep -nEI "$secret_re" -- . || true
  if git grep -qEI "$secret_re" -- .; then fail=1; fi

  echo "== suspicious filenames =="
  git ls-files | grep -Ei "$name_re" || true
  if git ls-files | grep -qEi "$name_re"; then fail=1; fi

  # Binary pass: `git grep -I` skips binary files, so run `strings` over every
  # tracked file that `file` reports as executable or data and fail on any
  # embedded host path. vendor/ and target/ are skipped; no other whitelist.
  echo "== embedded home paths in binaries =="
  if ! command -v file >/dev/null 2>&1 || ! command -v strings >/dev/null 2>&1; then
    echo "binary scan requires 'file' and 'strings' on PATH" >&2
    fail=1
  else
    local f kind count
    while IFS= read -r f; do
      [ -f "$f" ] || continue
      case "$f" in
        vendor/*|target/*) continue ;;
      esac
      kind="$(file -b "$f" 2>/dev/null || true)"
      case "$kind" in
        *executable*|*data*) ;;
        *) continue ;;
      esac
      # Feed via stdin: macOS `strings` skips non-section trailing bytes when
      # given a Mach-O path, but scans the whole stream on stdin (as GNU does).
      count="$(LC_ALL=C strings -a < "$f" 2>/dev/null | grep -aE "$bin_path_re" | wc -l | tr -d ' ' || true)"
      if [ "${count:-0}" -gt 0 ]; then
        echo "$f: ${count} embedded home-path string(s)"
        fail=1
      fi
    done < <(git ls-files)
  fi

  echo "== binary / UTF-16 secret and home-path scan =="
  local bf
  while IFS= read -r -d '' bf; do
    [ -f "$bf" ] || continue
    scan_normalized_path "$bf"
  done < <(git ls-files -z)
}

scan_staged() {
  echo "== staged absolute home paths =="
  git grep --cached -nEI "$path_re" -- . || true
  if git grep --cached -qEI "$path_re" -- .; then fail=1; fi

  echo "== staged secret-shaped strings =="
  git grep --cached -nEI "$secret_re" -- . || true
  if git grep --cached -qEI "$secret_re" -- .; then fail=1; fi

  echo "== staged suspicious filenames =="
  git diff --cached --name-only --diff-filter=ACMR | grep -Ei "$name_re" || true
  if git diff --cached --name-only --diff-filter=ACMR | grep -qEi "$name_re"; then fail=1; fi

  echo "== staged binary / UTF-16 secret and home-path scan =="
  local sf
  while IFS= read -r -d '' sf; do
    scan_normalized_blob ":$sf" "$sf"
  done < <(git diff --cached --name-only --diff-filter=ACMR -z)
}

scan_range() {
  echo "== delta absolute home paths =="
  git diff -U0 "$base"...HEAD | grep -E '^\+' | grep -nEI "$path_re" || true
  if git diff -U0 "$base"...HEAD | grep -E '^\+' | grep -qEI "$path_re"; then fail=1; fi

  echo "== delta secret-shaped strings =="
  git diff -U0 "$base"...HEAD | grep -E '^\+' | grep -nEI "$secret_re" || true
  if git diff -U0 "$base"...HEAD | grep -E '^\+' | grep -qEI "$secret_re"; then fail=1; fi

  echo "== delta binary / UTF-16 secret and home-path scan =="
  local rf
  while IFS= read -r -d '' rf; do
    scan_normalized_blob "HEAD:$rf" "$rf"
  done < <(git diff --name-only --diff-filter=ACMR -z "$base"...HEAD)
}

case "$mode" in
  staged) scan_staged ;;
  tree) scan_tree ;;
  range)
    [ -n "$base" ] || { echo "usage: $0 range <base-ref>"; exit 2; }
    scan_range
    ;;
  *) echo "usage: $0 [staged|tree|range <base-ref>]"; exit 2 ;;
esac

if [ "$fail" -ne 0 ]; then
  echo
  echo "PUBLIC HYGIENE FAILED: remove the listed path or secret before committing."
  exit 1
fi

echo "public hygiene: ok"

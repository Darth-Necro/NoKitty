#!/usr/bin/env bash
# Check test-vector provenance (specifications/RELEASE_V0_1.md S13, VERIFICATION_STRATEGY.md section 4.2).
#
# For every vector file under crates/nokitty/tests/vectors/:
#   - a sibling <name>.provenance.toml must exist;
#   - it must carry original, sources, license, retrieved, transformation and derived_sha256;
#   - derived_sha256 must equal the SHA-256 of the vector file as committed.
# Every manifest must also have a vector file. Exits non-zero on the first class of failure, after
# reporting every file in that class.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="$root/crates/nokitty/tests/vectors"

if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

fail=0
checked=0
shopt -s nullglob

for vec in "$dir"/*.txt; do
  name="$(basename "$vec" .txt)"
  man="$dir/$name.provenance.toml"
  if [ ! -f "$man" ]; then
    echo "missing manifest: ${man#"$root"/}" >&2
    fail=1
    continue
  fi
  for key in original sources license retrieved transformation derived_sha256; do
    if ! grep -Eq "^${key}[[:space:]]*=" "$man"; then
      echo "${man#"$root"/}: missing field '$key'" >&2
      fail=1
    fi
  done
  want="$(sed -nE 's/^derived_sha256[[:space:]]*=[[:space:]]*"([0-9a-f]{64})".*/\1/p' "$man")"
  got="$(sha "$vec")"
  if [ "$want" != "$got" ]; then
    echo "${vec#"$root"/}: SHA-256 $got does not match derived_sha256 '${want}'" >&2
    fail=1
  fi
  checked=$((checked + 1))
done

for man in "$dir"/*.provenance.toml; do
  name="$(basename "$man" .provenance.toml)"
  if [ ! -f "$dir/$name.txt" ]; then
    echo "manifest without vector file: ${man#"$root"/}" >&2
    fail=1
  fi
done

if [ "$checked" -eq 0 ]; then
  echo "check-vector-provenance: no vector files found under ${dir#"$root"/}" >&2
  exit 1
fi
if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "check-vector-provenance: $checked vector files match their provenance manifests"

#!/usr/bin/env bash
# Mutation testing with a pinned cargo-mutants: nokitty-core, and the facade's policy-enforcement
# paths (crates/nokitty/src/{context,ops,keys}.rs). Exclusions of equivalent mutants are in
# .cargo/mutants.toml and justified in docs/development/TESTING.md.
#
# Usage: OPENSSL_DIR=<OpenSSL 3.5.x prefix> bash scripts/ci-mutants.sh [output-dir]
# The facade run includes the #[ignore]d tests that need OpenSSL at runtime, as the native CI job does
# (scripts/ci-provider-openssl.sh), so the mock-provider tests and the native tests both count.
#
# Exit status: 0 if every mutant was caught or unviable in both runs; otherwise the first non-zero
# cargo-mutants status (2: missed mutants, 3: timeouts, 4: the unmutated tree failed its tests).
set -uo pipefail

want="${CARGO_MUTANTS_VERSION:-27.1.0}"
have="$(cargo mutants --version 2>/dev/null | awk '{print $2}')"
if [ "$have" != "$want" ]; then
  echo "ci-mutants.sh: need cargo-mutants $want, found '${have:-none}'" >&2
  echo "  cargo install cargo-mutants --version $want --locked" >&2
  exit 1
fi
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL 3.5.x install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$OPENSSL_DIR/bin:$PATH"
out="${1:-mutants-report}"
jobs="${MUTANTS_JOBS:-2}"
mkdir -p "$out/core" "$out/facade"

status=0
echo "==> cargo mutants -p nokitty-core"
cargo mutants -p nokitty-core --jobs "$jobs" --timeout 300 --cargo-arg=--locked \
  --output "$out/core"
rc=$?; [ "$status" -eq 0 ] && status=$rc

echo "==> cargo mutants -p nokitty (policy-enforcement paths)"
cargo mutants -p nokitty \
  -f crates/nokitty/src/context.rs -f crates/nokitty/src/ops.rs -f crates/nokitty/src/keys.rs \
  --jobs "$jobs" --timeout 300 --cargo-arg=--locked --output "$out/facade" \
  -- -- --include-ignored
rc=$?; [ "$status" -eq 0 ] && status=$rc

for part in core facade; do
  o="$out/$part/mutants.out"
  printf 'ci-mutants.sh: %-6s caught %s, missed %s, timeout %s, unviable %s\n' "$part" \
    "$(wc -l < "$o/caught.txt")" "$(wc -l < "$o/missed.txt")" \
    "$(wc -l < "$o/timeout.txt")" "$(wc -l < "$o/unviable.txt")"
done
exit "$status"

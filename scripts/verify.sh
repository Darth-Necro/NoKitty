#!/usr/bin/env bash
# Runs the local verification sequence documented in docs/development/TESTING.md.
# Each step is executed in order; the first failure stops the run with its exit status.
set -euo pipefail

cd "$(dirname "$0")/.."

step() {
  echo
  echo "==> $*"
  "$@"
}

step git diff --check
step cargo fmt --all -- --check
step cargo check --workspace --all-targets --locked
step cargo clippy --workspace --all-targets --locked -- -D warnings
step cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" step cargo doc --workspace --no-deps --locked
step cargo run --locked -q -p nokitty-cli -- --help
step cargo run --locked -q -p nokitty-cli -- --version
step bash scripts/check-docs.sh
step bash scripts/check-vector-provenance.sh

# NK-AMATH-014: the committed collision fixture is exactly what the independent reference generates.
if command -v python3 >/dev/null 2>&1; then
  step python3 verification/nokitty-amath/tools/collision_reference.py --check
else
  echo
  echo "NOTE: python3 not installed; the collision reference fixture was NOT regenerated." >&2
fi

if command -v cargo-deny >/dev/null 2>&1; then
  step cargo deny --locked check advisories bans licenses sources
else
  echo
  echo "NOTE: cargo-deny not installed; dependency policy NOT verified locally." >&2
  echo "      Install with: cargo install cargo-deny --version 0.22.3 --locked" >&2
fi

echo
echo "NOTE: tests marked #[ignore] need OpenSSL 3.5.x or 4.0/4.1 and were NOT run here." >&2
echo "      Run them with: OPENSSL_DIR=<prefix> LD_LIBRARY_PATH=<prefix>/lib \\" >&2
echo "      cargo test --workspace --locked -- --include-ignored" >&2

echo
echo "verify.sh: all executed steps passed"

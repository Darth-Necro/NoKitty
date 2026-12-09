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

# Runtime verification of the offline-operation and digital-sovereignty properties
# (docs/security/DIGITAL_SOVEREIGNTY.md). Needs Linux, strace and an OpenSSL >= 3.5 prefix in OPENSSL_DIR;
# when any is missing the check is reported as NOT run. A skipped phase (exit 77) is never reported as a pass.
if [ "$(uname -s)" = Linux ] && [ -n "${OPENSSL_DIR:-}" ] && command -v strace >/dev/null 2>&1; then
  echo
  echo "==> bash scripts/verify-offline.sh"
  offline_rc=0
  bash scripts/verify-offline.sh || offline_rc=$?
  case "$offline_rc" in
    0) ;;
    77) echo "NOTE: scripts/verify-offline.sh finished with skipped phases; offline operation is NOT fully verified locally." >&2 ;;
    *) exit "$offline_rc" ;;
  esac
else
  echo
  echo "NOTE: Linux, strace or OPENSSL_DIR missing; runtime offline-operation verification NOT run (scripts/verify-offline.sh)." >&2
fi

if command -v cargo-deny >/dev/null 2>&1; then
  step cargo deny --locked check advisories bans licenses sources
else
  echo
  echo "NOTE: cargo-deny not installed; dependency policy NOT verified locally." >&2
  echo "      Install with: cargo install cargo-deny --version 0.22.3 --locked" >&2
fi

echo
echo "verify.sh: all executed steps passed"

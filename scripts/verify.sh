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

# Structured assurance cases and the NK-LONG ledger (docs/assurance/README.md). Needs Python 3.11 or later;
# without it the check is reported as NOT run (exit 77). A skipped check is never reported as a pass.
echo
echo "==> bash scripts/check-evidence.sh"
evidence_rc=0
bash scripts/check-evidence.sh || evidence_rc=$?
case "$evidence_rc" in
  0) ;;
  77) echo "NOTE: scripts/check-evidence.sh did not run; assurance-case evidence is NOT validated locally." >&2 ;;
  *) exit "$evidence_rc" ;;
esac

# Standalone research crate: the recovery-reliability model (research/recovery-model/README.md). It is not a
# member of the product workspace; its reproduction script builds, tests, lints and cross-checks it offline.
# Exit 77 means every executed step passed but the independent Python cross-check did not run: not a pass.
echo
echo "==> bash research/recovery-model/tools/reproduce.sh"
research_rc=0
bash research/recovery-model/tools/reproduce.sh || research_rc=$?
case "$research_rc" in
  0) ;;
  77) echo "NOTE: the recovery-model reproduction ran without its independent cross-check; it is NOT fully verified locally." >&2 ;;
  *) exit "$research_rc" ;;
esac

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

#!/usr/bin/env bash
# Reproduces every result of the recovery-model research record from a clean checkout.
#
# Needs: the Rust toolchain pinned by the repository (rust-toolchain.toml; edition 2024, rust-version 1.97),
# and Python 3 for the independent cross-check. No network access, no dependencies, no environment variables.
# Exit status: 0 every step passed; 77 every executed step passed but the independent cross-check could not
# run (python3 missing), which is NOT a pass; any other status is the failing step's.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

step() {
  printf '\n==> %s\n' "$*"
}

step "environment"
cargo --version
rustc --version
if command -v python3 >/dev/null 2>&1; then python3 --version; else echo "python3: not found"; fi
git rev-parse HEAD 2>/dev/null || echo "(not a git checkout; no source revision to record)"

step "build (locked, offline)"
cargo build --locked --offline

step "tests: unit, known answers, differential against the oracle, negative, command line"
cargo test --locked --offline

step "differential run statistics (prints the models checked)"
cargo test --locked --offline --test differential -- --nocapture --test-threads=1 2>&1 | grep -E "^(differential:|test |test result)"

step "lints and formatting"
cargo clippy --locked --offline --all-targets -- -D warnings
cargo fmt --all -- --check

step "scenario reports are byte-identical to the committed reports"
shopt -s nullglob
count=0
for scenario in scenarios/*.txt; do
  case "$scenario" in *.report.txt) continue ;; esac
  ./target/debug/recovery-model --check "$scenario" | diff - "${scenario%.txt}.report.txt"
  echo "identical: $scenario"
  count=$((count + 1))
done
[ "$count" -ge 4 ] || { echo "expected at least four scenarios, found $count" >&2; exit 1; }

skipped=0
if command -v python3 >/dev/null 2>&1; then
  step "independent Python cross-check, including the live binary"
  python3 -B -I tools/crosscheck.py --binary ./target/debug/recovery-model

  step "negative control: the cross-check must reject a tampered report"
  control="$(mktemp -d)"
  trap 'rm -rf "$control"' EXIT
  mkdir "$control/tools"
  cp -R scenarios "$control/scenarios"
  cp tools/crosscheck.py "$control/tools/crosscheck.py"
  sed -i 's#^P(top event) = 107/#P(top event) = 108/#' "$control/scenarios/three-of-five-custodians.report.txt"
  if cmp -s scenarios/three-of-five-custodians.report.txt "$control/scenarios/three-of-five-custodians.report.txt"; then
    echo "negative control is broken: the tampering changed nothing" >&2
    exit 1
  fi
  if output="$(python3 -B -I "$control/tools/crosscheck.py" 2>&1)"; then
    echo "negative control FAILED: the cross-check accepted a tampered report" >&2
    exit 1
  fi
  printf '%s\n' "$output" | grep -q "P(top) reported 27/3125" || {
    echo "negative control rejected the tampered report for an unexpected reason:" >&2
    printf '%s\n' "$output" >&2
    exit 1
  }
  echo "negative control: the tampered report was rejected for the expected reason"
else
  echo
  echo "NOTE: python3 not found; the independent cross-check was NOT run." >&2
  skipped=1
fi

echo
if [ "$skipped" -eq 1 ]; then
  echo "reproduce.sh: executed steps passed; the independent cross-check was skipped (NOT a pass)"
  exit 77
fi
echo "reproduce.sh: all steps passed"

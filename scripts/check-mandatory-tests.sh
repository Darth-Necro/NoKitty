#!/usr/bin/env bash
# Fails unless every test named in scripts/mandatory-tests.txt appears as "ok" in the given libtest log.
# Guards against false green: ignored, filtered, renamed or deleted tests do not satisfy the gate.
# Usage: scripts/check-mandatory-tests.sh <test-output-log>
set -euo pipefail
cd "$(dirname "$0")/.."
log="${1:?path to captured cargo test output}"
[ -s "$log" ] || { echo "FAIL: empty or missing log $log" >&2; exit 1; }
missing=0
while IFS= read -r name; do
  case "$name" in ''|'#'*) continue ;; esac
  if ! grep -Eq "^test (.*::)?${name//::/::} \.\.\. ok$" "$log"; then
    echo "MISSING OR NOT OK: $name" >&2
    missing=$((missing + 1))
  fi
done < scripts/mandatory-tests.txt
if [ "$missing" -ne 0 ]; then
  echo "FAIL: $missing mandatory test(s) did not run and pass" >&2
  exit 1
fi
# The native job runs with --include-ignored, so nothing may be reported as ignored, and something
# must have run. This replaces a hand-maintained per-crate test count (formerly crypto-provider.yml).
if grep -Eq '^test result: .* [1-9][0-9]* ignored' "$log"; then
  grep -E '^test result: .* [1-9][0-9]* ignored' "$log" >&2
  echo "FAIL: tests reported as ignored in a run that includes ignored tests" >&2
  exit 1
fi
passed="$(sed -nE 's/^test result: ok\. ([0-9]+) passed.*/\1/p' "$log" | awk '{s += $1} END {print s + 0}')"
if [ "$passed" -eq 0 ]; then
  echo "FAIL: no test passed" >&2
  exit 1
fi
echo "check-mandatory-tests: $passed tests passed, 0 ignored"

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
echo "check-mandatory-tests: all mandatory tests ran and passed"

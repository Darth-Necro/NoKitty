#!/usr/bin/env bash
# Verifies the structured assurance cases and the NK-LONG requirement ledger (docs/assurance/README.md).
#
#   1. unit tests of the validator itself (they prove it rejects what it must reject);
#   2. a mutation check of the validator: removing any one of its rules in turn must make a unit test fail,
#      so no rule is enforced only by assumption (tools/check_rule_controls.py);
#   3. the validator on this repository;
#   4. a negative control on a temporary copy: renaming one test that a case cites must make the validator FAIL.
#      A validator that cannot fail proves nothing.
#
# Needs Python 3.11 or later (tomllib) and nothing else. Exit status: 0 pass, 1 failure,
# 77 not run because no suitable Python was found (a skipped check is never reported as passed).
set -euo pipefail
cd "$(dirname "$0")/.."

py=""
for candidate in python3 python3.13 python3.12 python3.11; do
  if command -v "$candidate" >/dev/null 2>&1 &&
    "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    py="$candidate"
    break
  fi
done
if [ -z "$py" ]; then
  echo "check-evidence: Python 3.11 or later not found; evidence validation NOT run" >&2
  exit 77
fi

echo "==> validator unit tests ($("$py" --version 2>&1))"
"$py" -B -I -m unittest discover -s tools/tests

echo
echo "==> rule controls: removing any one validator rule must fail a unit test"
"$py" -B -I tools/check_rule_controls.py --quiet

echo
echo "==> validator on the repository"
"$py" -B -I tools/check_evidence.py

echo
echo "==> negative control: a renamed cited test must be rejected"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --exclude=target --exclude=.git -cf - . | tar -xf - -C "$tmp"
mutated="$("$py" -B -I - "$tmp" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

root = Path(sys.argv[1])
for case in sorted((root / "docs/assurance/cases").glob("AC-*.toml")):
    data = tomllib.loads(case.read_text(encoding="utf-8"))
    for ev in data.get("evidence", []):
        ref = ev.get("ref", "")
        if ev.get("kind") == "test" and "::" in ref and not ev.get("outstanding"):
            path, symbol = ref.split("::", 1)
            target = root / path
            text = target.read_text(encoding="utf-8")
            changed = re.sub(r"\bfn\s+" + re.escape(symbol) + r"\b", "fn renamed_by_negative_control", text, count=1)
            if changed != text:
                target.write_text(changed, encoding="utf-8")
                print(f"{path}::{symbol}")
                sys.exit(0)
sys.exit("no cited test could be renamed: the negative control found nothing to mutate")
PY
)"
echo "mutated: $mutated"
if "$py" -B -I tools/check_evidence.py --root "$tmp" --quiet >"$tmp/control.out" 2>&1; then
  echo "FAIL: the validator accepted a case whose cited test was renamed" >&2
  exit 1
fi
if ! grep -q "no longer defines" "$tmp/control.out"; then
  echo "FAIL: the validator rejected the mutated copy for a different reason:" >&2
  cat "$tmp/control.out" >&2
  exit 1
fi
echo "ok: the renamed test was rejected ($(grep -c 'no longer defines' "$tmp/control.out") reference(s) reported stale)"

echo
echo "check-evidence: all checks passed"

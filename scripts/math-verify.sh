#!/usr/bin/env bash
# Single entry point for the mathematical-assurance evidence (NK-MATH-004..017). Does not replace verify.sh.
#
#   bash scripts/math-verify.sh [--skip-kani] [--skip-lean] [--skip-mutation] [--skip-models] [--evidence DIR]
#
# Every step is recorded in DIR/steps.tsv (name, exit, seconds, command) and DIR/MANIFEST.txt records the
# source revision, tool versions and SHA-256 of every fixture and evidence file. A skipped step is printed as
# SKIPPED and recorded as such: it is never counted as passed. Exit status is non-zero if any executed step failed.
# Deterministic seeds in tests select test vectors only; none feeds cryptographic randomness.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
EVID="$ROOT/target/math-evidence"
SKIP_KANI=0; SKIP_LEAN=0; SKIP_MUT=0; SKIP_MODELS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-kani) SKIP_KANI=1;; --skip-lean) SKIP_LEAN=1;; --skip-mutation) SKIP_MUT=1;; --skip-models) SKIP_MODELS=1; SKIP_MUT=1;;
    --evidence) EVID="$2"; shift;;
    *) echo "unknown argument $1" >&2; exit 64;;
  esac; shift
done
mkdir -p "$EVID"; : > "$EVID/steps.tsv"
FAILED=0

step() { # name, command...
  local name="$1"; shift
  local t0 t1 rc
  echo; echo "==> [$name] $*"
  t0=$(date +%s)
  "$@" 2>&1 | tee "$EVID/$name.log"; rc=${PIPESTATUS[0]}
  t1=$(date +%s)
  printf '%s\t%s\t%s\t%s\n' "$name" "$rc" "$((t1 - t0))" "$*" >> "$EVID/steps.tsv"
  [ "$rc" -eq 0 ] || { echo "STEP FAILED: $name (exit $rc)"; FAILED=1; }
}
# In CI (CI set) a missing tool is a failure, never a silent skip; explicit --skip-* flags stay allowed.
if [ -n "${CI:-}" ]; then export NOKITTY_REQUIRE_EXTERNAL=1; fi
missing_tool() { skipped "$1" "$2"; if [ -n "${CI:-}" ]; then echo "STEP FAILED: $1 (required tool missing in CI)"; FAILED=1; fi; }
skipped() { echo; echo "==> [$1] SKIPPED ($2)"; printf '%s\tSKIPPED\t0\t%s\n' "$1" "$2" >> "$EVID/steps.tsv"; }

if [ "$SKIP_MODELS" -eq 0 ]; then
# ---- isolation ----------------------------------------------------------------------------------
step isolation bash scripts/check-math-isolation.sh

# ---- independent oracle: fixtures must be exactly what the generator produces -----------------------
step oracle-fixtures python3 -I reference-models/nokitty-mathref/tools/gen_fixtures.py check

# ---- reference model ---------------------------------------------------------------------------------
step mathref-fmt bash -c 'cd reference-models/nokitty-mathref && cargo fmt --check'
step mathref-clippy bash -c 'cd reference-models/nokitty-mathref && cargo clippy --locked --all-targets -- -D warnings'
step mathref-test bash -c 'cd reference-models/nokitty-mathref && cargo test --locked --release'
if [ "$SKIP_MUT" -eq 0 ]; then
  step mathref-mutation python3 -I reference-models/nokitty-mathref/tools/mutation_check.py
else skipped mathref-mutation "--skip-mutation"; fi

# ---- production code against the models ----------------------------------------------------------------
step differential cargo test --locked -p nokitty-core --test math_differential
step policy-properties cargo test --locked -p nokitty-core --test policy_properties
else skipped models "--skip-models"; fi

# ---- Kani ---------------------------------------------------------------------------------------------
kani_run() { # harness, mode (proven|expect-panic|known-counterexample)
  local h="$1" mode="$2" out rc
  out="$(cd verification/nokitty-kani-math && cargo kani --harness "$h" 2>&1)"; rc=$?
  printf '%s\n' "$out" > "$EVID/kani-$h.log"
  case "$mode" in
    proven) [ $rc -eq 0 ] && grep -q '^VERIFICATION:- SUCCESSFUL' <<<"$out" && ! grep -q 'as expected' <<<"$out";;
    expect-panic) [ $rc -eq 0 ] && grep -q 'VERIFICATION:- SUCCESSFUL (encountered one or more panics as expected)' <<<"$out";;
    known-counterexample)
      if [ $rc -eq 0 ] && grep -q '^VERIFICATION:- SUCCESSFUL' <<<"$out"; then
        echo "NOTE: $h now VERIFIES: move it from KNOWN_COUNTEREXAMPLE to PROVEN in scripts/math-verify.sh" >&2; return 0
      fi
      [ $rc -ne 0 ] && grep -q '^VERIFICATION:- FAILED' <<<"$out" && grep -qi 'overflow' <<<"$out";;
  esac
}
if [ "$SKIP_KANI" -eq 0 ]; then
  if command -v cargo-kani >/dev/null 2>&1; then
    { cargo kani --version; } > "$EVID/kani-version.txt" 2>&1
    PROVEN="check_sizes_is_total_and_equals_its_specification invocation_budget_never_exceeds_its_limit
            encapsulation_key_check_rejects_lengths_0_to_40_with_wrong_length_error
            mlkem512_modulus_check_is_exact_and_reports_the_first_offender
            oid_decode_is_total oid_encode_is_total_on_two_arcs"
    DETECTION="detection_check_a_defective_size_gate_is_caught detection_check_a_defective_modulus_check_is_caught"
    KNOWN_COUNTEREXAMPLES=""
    for h in $PROVEN; do step "kani-$h" kani_run "$h" proven; done
    for h in $DETECTION; do step "kani-$h" kani_run "$h" expect-panic; done
    for h in $KNOWN_COUNTEREXAMPLES; do step "kani-$h" kani_run "$h" known-counterexample; done
  else
    missing_tool kani "cargo-kani not installed (cargo install kani-verifier --locked && cargo kani setup)"
  fi
else skipped kani "--skip-kani"; fi

# ---- Lean ---------------------------------------------------------------------------------------------
lean_check() {
  ( cd formal/lean && lake build ) || return 1
  # No unfinished or assumed proofs, no kernel-bypassing tactics, no new axioms.
  if grep -RnE '\b(sorry|admit|native_decide)\b|^\s*axiom\b' formal/lean/NoKittyFormal formal/lean/NoKittyFormal.lean; then
    echo "forbidden construct in formal/lean" >&2; return 1; fi
  local f="$EVID/lean-axioms.lean"
  { echo 'import NoKittyFormal'
    grep -hoE '^theorem [A-Za-z0-9_]+' formal/lean/NoKittyFormal/*.lean | sed 's/^theorem /#print axioms NoKittyFormal./'; } > "$f"
  ( cd formal/lean && lake env lean "$f" ) > "$EVID/lean-axioms.txt" 2>&1 || return 1
  # Allowed: no axioms, or only the three standard ones; anything else (e.g. ofReduceBool, sorryAx) fails.
  if grep -E 'axioms:' "$EVID/lean-axioms.txt" | grep -Eq 'sorryAx|ofReduceBool|trustCompiler'; then
    echo "a theorem depends on an unsound or compiler-trusting axiom" >&2; return 1; fi
  ! grep -qE '(^|: )error\b' "$EVID/lean-axioms.txt"
}
if [ "$SKIP_LEAN" -eq 0 ]; then
  if command -v lake >/dev/null 2>&1; then
    lean --version > "$EVID/lean-version.txt" 2>&1
    step lean lean_check
  else missing_tool lean "lake not on PATH (see docs/assurance/MATH_REPRODUCIBILITY.md)"; fi
else skipped lean "--skip-lean"; fi

# ---- manifest -------------------------------------------------------------------------------------------
{
  echo "revision: $(git rev-parse HEAD 2>/dev/null || echo unknown)$(git diff --quiet 2>/dev/null || echo ' (+uncommitted changes)')"
  echo "rustc: $(rustc --version)"; echo "cargo: $(cargo --version)"
  echo "python: $(python3 -I --version 2>&1)"
  command -v cargo-kani >/dev/null && cat "$EVID/kani-version.txt" 2>/dev/null | sed 's/^/kani: /'
  command -v lean >/dev/null && sed 's/^/lean: /' "$EVID/lean-version.txt" 2>/dev/null
  echo "os: $(uname -srm)"
  echo "fixture and source hashes (sha256):"
  ( cd "$ROOT" && sha256sum reference-models/nokitty-mathref/fixtures/* reference-models/nokitty-mathref/tools/*.py formal/lean/NoKittyFormal/*.lean verification/nokitty-kani-math/src/*.rs scripts/math-verify.sh ) | sed 's/^/  /'
  echo "steps (name, exit, seconds):"; cut -f1-3 "$EVID/steps.tsv" | sed 's/^/  /'
} > "$EVID/MANIFEST.txt"

echo; echo "evidence: $EVID"
if [ "$FAILED" -ne 0 ]; then echo "math-verify.sh: FAILED"; exit 1; fi
echo "math-verify.sh: all executed steps passed (see SKIPPED lines above for steps that did not run)"

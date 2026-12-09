#!/usr/bin/env bash
# Run the Kani bounded model-checking harnesses in verification/nokitty-kani, one at a time.
#
# Usage: bash scripts/ci-kani.sh [out-dir]
#
# `-Z stubbing` is passed to every run; the compositional harnesses need it (src/lib.rs).
#
# Each harness runs alone (CBMC memory use is high) under its own wall-clock limit. A harness that
# fails, or that does not finish within its limit, fails the script: a timeout is not a proof.
# Results are written to <out-dir>/kani-results.tsv (harness, exit status, seconds, verdict) and the
# full log of each harness to <out-dir>/<harness>.log.
#
# Requires kani-verifier 0.68.0 (`cargo install --locked kani-verifier --version 0.68.0` followed by
# `cargo kani setup`). The harnesses, their bounds and their measured run times are listed in
# verification/nokitty-kani/README.md; the list below must match that file.
set -uo pipefail

out="${1:-kani-results}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$(dirname "$0")/../verification/nokitty-kani"

# harness (module path)  wall-clock-limit-seconds
# Only harnesses that verified locally within the limit are listed. The others in src/lib.rs did not
# complete (CBMC out of memory, or over the limit); they are recorded in the README and not run here.
harnesses=(
  "proofs::oid_decode_is_total_12 1200"
  "proofs::pem_decode_public_key_label_is_total 1200"
  "proofs::check_encapsulation_key_mlkem512_is_exact 1200"
  "compositional::decode_spki_is_total_with_oid_stub 1200"
  "compositional::decode_pkcs8_seed_is_total_with_oid_stub 1200"
)

printf 'harness\texit\tseconds\tverdict\n' > "$out/kani-results.tsv"
failed=0
for entry in "${harnesses[@]}"; do
  read -r path limit <<< "$entry"
  h="${path#*::}"
  echo "== $path (limit ${limit}s)"
  start=$(date +%s)
  timeout "$limit" cargo kani -Z stubbing --harness "$path" --exact > "$out/$h.log" 2>&1
  rc=$?
  secs=$(( $(date +%s) - start ))
  if [ "$rc" -eq 0 ] && grep -q '^VERIFICATION:- SUCCESSFUL' "$out/$h.log"; then
    verdict=SUCCESSFUL
  elif [ "$rc" -eq 124 ]; then
    verdict=TIMEOUT
  else
    verdict=FAILED
  fi
  grep -E '^(SUMMARY|VERIFICATION|Complete)|failed' "$out/$h.log" | tail -4
  printf '%s\t%s\t%s\t%s\n' "$h" "$rc" "$secs" "$verdict" >> "$out/kani-results.tsv"
  echo "$h: $verdict (exit $rc, ${secs}s)"
  [ "$verdict" = SUCCESSFUL ] || failed=1
done

cat "$out/kani-results.tsv"
if [ "$failed" -ne 0 ]; then
  echo "ci-kani.sh: at least one harness did not verify" >&2
  exit 1
fi
echo "ci-kani.sh: all harnesses verified"

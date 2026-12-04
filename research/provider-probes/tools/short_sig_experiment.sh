#!/usr/bin/env bash
# Records how liboqs behaves when OQS_SIG_verify is handed a signature shorter than length_signature,
# bypassing this crate's wrapper checks. Each case runs in its own throw-away process.
# Usage: short_sig_experiment.sh <path-to-provider-probe>
# cut >= signature length passes a zero-length slice with a dangling (non-readable) pointer.
bin="$1"
for alg in ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f Falcon-512; do
  for cut in 1 100 100000; do
    out=$("$bin" raw-short-sig "$alg" "$cut" 2>&1); rc=$?
    printf '%-20s cut=%-7s exit=%-4s %s\n' "$alg" "$cut" "$rc" "$(echo "$out" | head -1)"
  done
done

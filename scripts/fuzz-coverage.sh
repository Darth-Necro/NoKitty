#!/usr/bin/env bash
# Per-target line coverage of the fuzz corpora (fuzz/README.md, "Coverage").
#
# Usage: scripts/fuzz-coverage.sh <out-dir> [corpus-root]
#   corpus-root defaults to fuzz/corpus. Each target is run over corpus-root/<target> with
#   `cargo fuzz coverage`, and `llvm-cov report` writes <out-dir>/<target>.txt. <out-dir>/summary.tsv
#   lists target, covered lines and total lines of nokitty-core and nokitty-refmodel code (the harness,
#   std and dependencies are excluded).
# Requires: the pinned nightly with llvm-tools-preview, and cargo-fuzz.
set -euo pipefail

NIGHTLY="${NIGHTLY:-nightly-2026-12-05}"
out="$(mkdir -p "$1" && cd "$1" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"
corpus_root="$(cd "${2:-$root/fuzz/corpus}" && pwd)"

host="$(rustc +"$NIGHTLY" -vV | sed -n 's/^host: //p')"
llvm_cov="$(rustc +"$NIGHTLY" --print sysroot)/lib/rustlib/$host/bin/llvm-cov"
[ -x "$llvm_cov" ] || { echo "fuzz-coverage: llvm-cov not found; install llvm-tools-preview for $NIGHTLY" >&2; exit 2; }

cd "$root/fuzz"
printf 'target\tcovered_lines\ttotal_lines\tline_percent\n' > "$out/summary.tsv"
for t in $(cargo +"$NIGHTLY" fuzz list); do
  dir="$corpus_root/$t"
  if [ ! -d "$dir" ] || [ -z "$(ls -A "$dir")" ]; then
    echo "fuzz-coverage: $t has no corpus in $dir; skipped" >&2
    printf '%s\t-\t-\t-\n' "$t" >> "$out/summary.tsv"
    continue
  fi
  rm -rf "coverage/$t"
  cargo +"$NIGHTLY" fuzz coverage "$t" "$dir" > "$out/$t.build.log" 2>&1
  bin="target/$host/coverage/$host/release/$t"
  "$llvm_cov" report "$bin" -instr-profile="coverage/$t/coverage.profdata" \
    -ignore-filename-regex='(/rustc/|/\.cargo/registry/|/fuzz_targets/)' > "$out/$t.txt"
  read -r covered total < <(awk '/^TOTAL/ {print $8 - $9, $8}' "$out/$t.txt")
  pct="$(awk -v c="$covered" -v n="$total" 'BEGIN { printf "%.2f", n ? 100 * c / n : 0 }')"
  printf '%s\t%s\t%s\t%s\n' "$t" "$covered" "$total" "$pct" >> "$out/summary.tsv"
done
cat "$out/summary.tsv"

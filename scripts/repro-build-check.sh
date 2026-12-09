#!/usr/bin/env bash
# Reproducibility experiment for the release CLI binary. Supports S16 of specifications/RELEASE_V0_1.md and
# docs/architecture/SUPPLY_CHAIN.md section 4; directive item NK-PRO-D010 (provisional notation, see
# docs/development/MATURITY_FRAMEWORK.md).
#
# Question: does `cargo build --release --locked -p nokitty-cli` from the same source revision produce a
# bit-identical `nokitty` binary when the checkout directory, the target directory, the cargo home (and so the
# registry source paths) and SOURCE_DATE_EPOCH differ, with and without `--remap-path-prefix`?
#
# Method: export the revision with `git archive` into independent clean directories, build each with its own
# target directory, then compare SHA-256 and bytes. Nine builds, each with a fresh target directory:
#   P1 src-a, cargo-home-1, epoch 1, no remapping   \  which differences appear without remapping?
#   P2 src-b, cargo-home-1, epoch 2, no remapping   |  P1 vs P2: checkout dir, target dir, epoch
#   P3 src-b, cargo-home-2, epoch 2, no remapping   /  P1 vs P3: additionally the cargo home (registry paths)
#   R1 src-a, cargo-home-1, epoch 1, remapped       \  the release recipe with path remapping
#   R2 src-b, cargo-home-2, epoch 2, remapped       /  R1 vs R2: everything differs, paths are remapped
#   D1 src-a, cargo-home-1, DWARF kept, no remapping \ sensitivity control: with debug info the absolute paths
#   D2 src-b, cargo-home-2, DWARF kept, no remapping /  are embedded, so D1 vs D2 must DIFFER, otherwise the
#                                                      comparison cannot see path embedding at all
#   D3 src-a, cargo-home-1, DWARF kept, remapped    \  D3 vs D4 must be IDENTICAL: shows that the remapping
#   D4 src-b, cargo-home-2, DWARF kept, remapped    /  flags remove the embedded paths
#
# Exit status: 0 if R1 and R2 are bit-identical, 1 if they differ, 2 if a build or the setup failed. The P and D
# series are informational (the D series qualifies how much the P and R results mean) and never change it.
#
# Scope and limits: one host, one toolchain, one linker, one libc, one set of OpenSSL headers. It does not test
# a different machine, a different libc or linker, or the effect of the build-time OpenSSL version. A passing run
# supports a reproducibility statement for exactly the environment printed in the report; it is not a SLSA claim.
# Needs: git, tar, cargo (offline, with the dependency cache already populated), sha256sum, cmp, readelf,
# strings. Writes only below WORKDIR; the default is a fresh `mktemp -d`.
#
# Usage: scripts/repro-build-check.sh [WORKDIR]   (WORKDIR must not exist or must be empty)
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
rev=$(git -C "$repo" rev-parse HEAD)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
work=${1:-$(mktemp -d)}
if [ -e "$work" ] && [ -n "$(ls -A "$work" 2>/dev/null)" ]; then
  echo "error: $work exists and is not empty" >&2
  exit 2
fi
mkdir -p "$work"
work=$(cd "$work" && pwd)

echo "== environment"
echo "source revision : $rev"
echo "Cargo.lock sha256: $(git -C "$repo" show "$rev:Cargo.lock" | sha256sum | cut -d' ' -f1)"
echo "work directory  : $work"
echo "host            : $(uname -srm)"
rustc -Vv | sed 's/^/rustc            : /'
echo "cargo           : $(cargo --version)"
echo "cc              : $(cc --version | head -1)"
echo "ld              : $(ld --version | head -1)"
echo "libc            : $(ldd --version 2>&1 | head -1)"
if [ -n "${OPENSSL_DIR:-}" ]; then
  # The version of the headers that are actually used, not that of the system installation.
  header="$OPENSSL_DIR/include/openssl/opensslv.h"
  version=$(sed -n 's/^# *define OPENSSL_VERSION_STR "\(.*\)".*/\1/p' "$header" 2>/dev/null | head -1)
  echo "OpenSSL (OPENSSL_DIR): $OPENSSL_DIR, headers ${version:-version not found in $header}"
else
  echo "OpenSSL (system)     : $(pkg-config --modversion openssl 2>/dev/null || echo 'not found by pkg-config')"
fi
echo

# Independent cargo homes: the second holds a copy of the registry cache so that registry sources live at a
# different absolute path. Offline builds then need no network.
mkdir -p "$work/cargo-home-1" "$work/cargo-home-2"
cp -a "$cargo_home/registry" "$work/cargo-home-1/registry"
cp -a "$cargo_home/registry" "$work/cargo-home-2/registry"
for d in a b; do
  mkdir -p "$work/src-$d"
  git -C "$repo" archive "$rev" | tar -x -C "$work/src-$d"
done

build() { # build <label> <src-dir-letter> <cargo-home-number> <source-date-epoch> <remap: yes|no> [dwarf: yes|no]
  local label=$1 src="$work/src-$2" ch="$work/cargo-home-$3" epoch=$4 remap=$5 dwarf=${6:-no} flags=""
  local -a profile=()
  if [ "$remap" = yes ]; then
    flags="--remap-path-prefix=$src=/build/src --remap-path-prefix=$ch=/build/cargo"
  fi
  if [ "$dwarf" = yes ]; then
    # Cargo strips debug info from release builds by default; keep it so that source paths reach the binary.
    profile=(CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=none)
  fi
  if ! (cd "$src" && env CARGO_HOME="$ch" CARGO_TARGET_DIR="$work/target-$label" \
        SOURCE_DATE_EPOCH="$epoch" RUSTFLAGS="$flags" ${profile[@]+"${profile[@]}"} \
        cargo build --release --locked --offline -p nokitty-cli) >"$work/build-$label.log" 2>&1; then
    echo "error: build $label failed; see $work/build-$label.log" >&2
    tail -20 "$work/build-$label.log" >&2
    exit 2
  fi
  cp "$work/target-$label/release/nokitty" "$work/nokitty-$label"
  printf '%-3s src-%s cargo-home-%s epoch=%-10s remap=%-3s dwarf=%-3s sha256=%s bytes=%s\n' "$label" "$2" "$3" "$epoch" "$remap" "$dwarf" \
    "$(sha256sum "$work/nokitty-$label" | cut -d' ' -f1)" "$(stat -c %s "$work/nokitty-$label")"
}

section_histogram() { # <reference ELF> <other ELF>: ELF sections that hold differing bytes (first 5000 differences)
  local -a names=() starts=() ends=()
  local idx name type addr off size _rest
  while read -r idx name type addr off size _rest; do
    [ "$idx" = 0 ] && continue
    [ "$type" = NOBITS ] && continue
    names+=("$name")
    starts+=($((16#$off)))
    ends+=($((16#$off + 16#$size)))
  done < <(readelf -SW "$1" | sed -E 's/^ *\[ *([0-9]+)\] +/\1 /' | awk '$1 ~ /^[0-9]+$/ && NF >= 6')
  cmp -l "$1" "$2" | head -5000 | awk '{print $1 - 1}' | while read -r pos; do
    hit="(outside any section)"
    for i in "${!names[@]}"; do
      if ((pos >= starts[i] && pos < ends[i])); then hit=${names[i]}; break; fi
    done
    printf '%s\n' "$hit"
  done | sort | uniq -c | sort -rn | sed 's/^/      /'
}

compare() { # compare <label-a> <label-b>
  local a="$work/nokitty-$1" b="$work/nokitty-$2"
  if cmp -s "$a" "$b"; then
    echo "$1 vs $2: IDENTICAL"
    return 0
  fi
  echo "$1 vs $2: DIFFERENT"
  echo "    differing bytes : $(cmp -l "$a" "$b" | wc -l) (sizes $(stat -c %s "$a") and $(stat -c %s "$b"))"
  echo "    sections holding the first 5000 differences:"
  section_histogram "$a" "$b"
  echo "    first differing printable strings (diff of strings -n 8):"
  diff <(strings -a -n 8 "$a") <(strings -a -n 8 "$b") | head -12 | sed 's/^/      /' || true
  return 1
}

echo "== builds (cargo build --release --locked --offline -p nokitty-cli, fresh target directory each)"
build P1 a 1 1000000000 no
build P2 b 1 1700000000 no
build P3 b 2 1700000000 no
build R1 a 1 1000000000 yes
build R2 b 2 1700000000 yes
build D1 a 1 1000000000 no yes
build D2 b 2 1700000000 no yes
build D3 a 1 1000000000 yes yes
build D4 b 2 1700000000 yes yes
echo

echo "== comparisons"
compare P1 P2 || true
compare P1 P3 || true
rc=0
compare R1 R2 || rc=1
echo "-- sensitivity controls (binaries that keep DWARF, so that source paths are embedded)"
control_sees_paths=no
compare D1 D2 || control_sees_paths=yes
compare D3 D4 || true
echo
if [ "$rc" = 0 ]; then
  echo "result: R1 and R2 are bit-identical in the environment above"
else
  echo "result: R1 and R2 differ; the release binary is NOT reproducible in the environment above"
fi
if [ "$control_sees_paths" = yes ]; then
  echo "control: D1 and D2 differ, so the comparison can see embedded paths; identical P/R pairs are informative"
else
  echo "control: D1 and D2 are identical; this method could not see embedded paths here and the P/R results"
  echo "         say nothing about path independence"
fi
exit "$rc"

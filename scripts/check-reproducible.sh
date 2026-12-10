#!/usr/bin/env bash
# Reproducible-build check for the CLI (SUPPLY_CHAIN.md, "Reproducible builds").
#
# Builds `-p nokitty-cli --release --locked` twice, each time in a new, empty target directory, with
# SOURCE_DATE_EPOCH set to the commit time and the checkout and Cargo home remapped by
# --remap-path-prefix. The second build also runs from a copy of the checkout at a different path, so
# the comparison detects any absolute build path that reaches the binary. Exits 0 when the SHA-256
# of the two `nokitty` binaries match, 1 when they differ.
#
# Usage: scripts/check-reproducible.sh [work-dir]
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:-$(mktemp -d)}"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH

build() { # build <source-dir> <target-dir>
  local src="$1" tgt="$2"
  (
    cd "$src"
    RUSTFLAGS="--remap-path-prefix=$src=/nokitty --remap-path-prefix=$cargo_home=/cargo" \
      CARGO_TARGET_DIR="$tgt" \
      cargo build -p nokitty-cli --release --locked --quiet
  )
  sha256sum "$tgt/release/nokitty" | cut -d' ' -f1
}

# Copy of the tracked files at a different absolute path.
copy="$work/src-copy"
rm -rf "$copy" "$work/t1" "$work/t2"
mkdir -p "$copy"
git -C "$root" ls-files -z | (cd "$root" && xargs -0 cp --parents -t "$copy")

h1="$(build "$root" "$work/t1")"
h2="$(build "$copy" "$work/t2")"
echo "build 1 ($root):  $h1"
echo "build 2 ($copy): $h2"
echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
if [ "$h1" = "$h2" ]; then
  echo "check-reproducible: identical"
else
  echo "check-reproducible: DIFFERENT" >&2
  exit 1
fi

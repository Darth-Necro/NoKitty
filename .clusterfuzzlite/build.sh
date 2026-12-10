#!/bin/bash -eu
# ClusterFuzzLite / OSS-Fuzz build script: builds every target in fuzz/ and packages its committed seeds.
# Inputs from the base image: $SRC, $OUT, $SANITIZER, and the `cargo` wrapper that turns
# `cargo fuzz build` into a coverage build when SANITIZER=coverage.

# The workspace requires Rust 1.97; use the same pinned nightly as .github/workflows/assurance.yml.
NIGHTLY="${NOKITTY_NIGHTLY:-nightly-2026-12-05}"
rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src,llvm-tools-preview
export RUSTUP_TOOLCHAIN="$NIGHTLY"

cd "$SRC/nokitty/fuzz"
# Fail if fuzz/Cargo.lock is out of date instead of letting the build rewrite it.
cargo fetch --locked

cargo fuzz build -O

targets=$(cargo fuzz list)
release="$(cargo metadata --format-version 1 --no-deps | jq -r '.target_directory')/x86_64-unknown-linux-gnu/release"
for t in $targets; do
  cp "$release/$t" "$OUT/$t"
  # Seed corpus: only the committed seed-* files (fuzz/.gitignore excludes everything else).
  seeds=(corpus/"$t"/seed-*)
  if [ -e "${seeds[0]}" ]; then
    zip -q -j "$OUT/${t}_seed_corpus.zip" "${seeds[@]}"
  fi
done

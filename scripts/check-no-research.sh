#!/usr/bin/env bash
# H-5 / H-6 / S10: the default build graph and the release CLI binary must contain no research (liboqs) code.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "H-5: dependency graph of the default CLI build"
tree="$(cargo tree -p nokitty-cli --locked --offline -e normal --prefix none 2>&1)" || { echo "$tree"; exit 1; }
if grep -Eiq 'oqs|liboqs' <<<"$tree"; then
  echo "FAIL: research crate present in default dependency graph" >&2
  grep -Ei 'oqs' <<<"$tree" >&2
  exit 1
fi
echo "ok: no oqs crate in the default graph"

echo "H-6: release binary"
cargo build --release -p nokitty-cli --locked --offline >/dev/null
# Inspect the binary that cargo just built. CARGO_TARGET_DIR moves it; a target directory set in
# .cargo/config.toml instead is not detected here.
bin="${CARGO_TARGET_DIR:-target}/release/nokitty"
[ -x "$bin" ] || { echo "FAIL: $bin not built" >&2; exit 1; }
if strings -a "$bin" | grep -Eiq 'liboqs|OQS_KEM|OQS_SIG|nokitty-oqs|nokitty_oqs'; then
  echo "FAIL: research symbols or strings present in release binary" >&2
  strings -a "$bin" | grep -Ei 'liboqs|OQS_KEM|OQS_SIG|nokitty.oqs' | head >&2
  exit 1
fi
echo "ok: no research strings in $bin"

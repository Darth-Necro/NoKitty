#!/usr/bin/env bash
# NK-MATH-016: research / verification code cannot enter a production build.
#
# Facts enforced (each prints ok or fails the script):
#  1. The product workspace lists neither nokitty-mathref nor nokitty-kani, and its lockfile has no such package.
#  2. No product manifest mentions them.
#  3. No product *library or binary* source mentions them; only files under crates/*/tests/ may include the
#     reference sources (as `#[path]` modules compiled into test binaries).
#  4. The default CLI build graph (normal + build dependencies) contains neither.
set -euo pipefail
cd "$(dirname "$0")/.."
pat='nokitty[-_]mathref|nokitty[-_]kani([-_]math)?|reference-models/nokitty-mathref|verification/nokitty-kani(-math)?'

echo "1: workspace membership and lockfile"
members="$(cargo metadata --locked --offline --format-version 1 --no-deps | python3 -I -c 'import json,sys; print("\n".join(p["name"] for p in json.load(sys.stdin)["packages"]))')"
if grep -Eq "$pat" <<<"$members"; then echo "FAIL: verification crate is a workspace member" >&2; exit 1; fi
if grep -Eq "$pat" Cargo.lock; then echo "FAIL: verification crate appears in Cargo.lock" >&2; exit 1; fi
echo "ok"

echo "2: product manifests"
if grep -REl "$pat" --include=Cargo.toml Cargo.toml crates; then echo "FAIL: a product manifest names a verification crate" >&2; exit 1; fi
echo "ok"

echo "3: product sources (everything under crates/ except crates/*/tests/)"
hits="$(grep -REl "$pat" --include='*.rs' crates | grep -Ev '^crates/[^/]+/tests/' || true)"
if [ -n "$hits" ]; then echo "FAIL: non-test source refers to a verification crate:" >&2; echo "$hits" >&2; exit 1; fi
echo "ok"

echo "4: default CLI build graph"
tree="$(cargo tree -p nokitty-cli --locked -e normal,build --prefix none)"
if grep -Eiq 'mathref|nokitty-kani' <<<"$tree"; then echo "FAIL: verification crate in the default CLI graph" >&2; exit 1; fi
echo "ok"
echo "check-math-isolation: all checks passed"

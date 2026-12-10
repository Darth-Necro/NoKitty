#!/usr/bin/env bash
# Public API stability gate for the published library crates (`nokitty`, `nokitty-core`).
#
# Regenerates each crate's public API listing with cargo-public-api (default features; blanket impls
# omitted, auto-trait impls such as Send/Sync kept because they are part of the API) and compares it
# with the committed snapshot in api/. Any difference fails, so an API change must arrive together
# with an updated snapshot that a reviewer can read in the diff.
#
# Usage:
#   scripts/check-public-api.sh            compare (CI)
#   scripts/check-public-api.sh --bless    rewrite the snapshots after an intended API change
#
# Requirements: cargo-public-api $CARGO_PUBLIC_API_VERSION (`cargo install cargo-public-api --version
# <v> --locked`) and the pinned nightly $NIGHTLY with rustdoc JSON support (rustdoc JSON is unstable,
# so the two versions are pinned together and bumped together).
set -euo pipefail
cd "$(dirname "$0")/.."
NIGHTLY="${NIGHTLY:-nightly-2026-12-05}"
CARGO_PUBLIC_API_VERSION="${CARGO_PUBLIC_API_VERSION:-0.53.0}"

have="$(cargo public-api --version 2>/dev/null | awk '{print $2}' || true)"
if [ "$have" != "$CARGO_PUBLIC_API_VERSION" ]; then
  echo "check-public-api: need cargo-public-api $CARGO_PUBLIC_API_VERSION, found '${have:-none}'" >&2
  echo "install: cargo install cargo-public-api --version $CARGO_PUBLIC_API_VERSION --locked" >&2
  exit 1
fi

bless=0
[ "${1:-}" = "--bless" ] && bless=1
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
status=0
# cargo-public-api cannot forward --locked to cargo; the same guarantee is enforced by failing if the
# run changed Cargo.lock.
lock_before="$(sha256sum Cargo.lock)"
for crate in nokitty-core nokitty; do
  cargo "+$NIGHTLY" public-api --package "$crate" --simplified --color never \
    > "$out/$crate.txt" 2> "$out/$crate.err" || {
      cat "$out/$crate.err" >&2
      echo "check-public-api: generating the API of $crate failed" >&2
      exit 1
    }
  if [ "$bless" -eq 1 ]; then
    cp "$out/$crate.txt" "api/$crate.txt"
    echo "check-public-api: wrote api/$crate.txt ($(wc -l < "api/$crate.txt") lines)"
  elif ! diff -u "api/$crate.txt" "$out/$crate.txt"; then
    echo "check-public-api: the public API of $crate differs from api/$crate.txt." >&2
    echo "If the change is intended, run scripts/check-public-api.sh --bless and commit api/." >&2
    status=1
  else
    echo "check-public-api: $crate matches api/$crate.txt ($(wc -l < "api/$crate.txt") lines)"
  fi
done
if [ "$(sha256sum Cargo.lock)" != "$lock_before" ]; then
  echo "check-public-api: Cargo.lock changed while generating the API (would fail --locked)" >&2
  exit 1
fi
exit "$status"

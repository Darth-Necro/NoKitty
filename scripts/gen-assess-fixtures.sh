#!/usr/bin/env bash
# Regenerates the synthetic certificate and public-key fixtures used by nokitty-assess tests.
# Private keys are generated in a temporary directory and destroyed; only public objects are kept.
# Requires the `openssl` command-line tool. Output is not byte-reproducible (keys are random); the tests
# assert properties of the objects, not their bytes.
set -euo pipefail
out="$(cd "$(dirname "$0")/.." && pwd)/crates/nokitty-assess/tests/fixtures"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out"
subj="/CN=nokitty-synthetic-fixture"

mk() { # name, key-gen args..., then -- and x509 args
  local name="$1"; shift
  local -a keyargs=() certargs=()
  while [[ "$1" != "--" ]]; do keyargs+=("$1"); shift; done; shift
  certargs=("$@")
  openssl genpkey "${keyargs[@]}" -out "$tmp/$name.key" 2>/dev/null
  openssl req -new -x509 -key "$tmp/$name.key" -subj "$subj" "${certargs[@]}" -out "$out/$name.cert.pem"
  openssl pkey -in "$tmp/$name.key" -pubout -out "$out/$name.pub.pem"
}

mk rsa2048-sha256 -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -- -sha256 -days 36500
mk rsa1024-sha256 -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -- -sha256 -days 36500
mk rsa2048-sha1   -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -- -sha1 -days 36500
mk rsa2048-sha1-ca -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -- -sha1 -days 36500 -addext basicConstraints=critical,CA:TRUE
mk ec-p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -- -sha256 -days 36500
mk ec-p384 -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -- -sha384 -days 36500
mk ed25519 -algorithm ED25519 -- -days 36500
echo "wrote fixtures to $out"

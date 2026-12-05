#!/usr/bin/env bash
# Research cross-provider (liboqs) checks for the non-blocking CI job. The crate is standalone.
# Usage: OPENSSL_DIR=<prefix> NK_LIBOQS_DIR=<prefix> scripts/ci-provider-research.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
: "${NK_LIBOQS_DIR:?set NK_LIBOQS_DIR to a liboqs install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib:$NK_LIBOQS_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

step() { echo; echo "==> $*"; "$@"; }

cd crates/nokitty-oqs
step cargo fmt -- --check
step cargo clippy --all-targets --locked -- -D warnings
step cargo test --locked
echo
echo "ci-provider-research.sh: all steps passed"

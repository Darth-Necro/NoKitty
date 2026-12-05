#!/usr/bin/env bash
# Runs the provider test suites that need native libraries (not run by the product CI image):
#   * nokitty-core        (workspace crate; no native dependency)
#   * nokitty-openssl     (workspace crate; needs OpenSSL 3.5.x or 4.0/4.1 at link and run time)
#   * nokitty-oqs         (standalone package; needs liboqs and, for interop tests, the same OpenSSL)
# Usage: OPENSSL_DIR=<prefix> NK_LIBOQS_DIR=<prefix> scripts/provider-verify.sh
# Build the pinned providers with research/provider-probes/tools/build_providers.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
: "${NK_LIBOQS_DIR:?set NK_LIBOQS_DIR to a liboqs install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib:$NK_LIBOQS_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

step() { echo; echo "==> $*"; "$@"; }

step cargo test -p nokitty-core --locked
# --include-ignored runs the tests that require OpenSSL >= 3.5 at runtime.
step cargo test -p nokitty-openssl --locked -- --include-ignored
# Facade and CLI against the real provider: enforcement path, negative tests, `openssl` CLI interop.
step cargo test -p nokitty --locked -- --include-ignored
step cargo test -p nokitty-cli --locked -- --include-ignored
(
  cd crates/nokitty-oqs
  step cargo fmt -- --check
  step cargo clippy --all-targets --locked -- -D warnings
  step cargo test --locked
)
echo
echo "provider-verify.sh: all steps passed"

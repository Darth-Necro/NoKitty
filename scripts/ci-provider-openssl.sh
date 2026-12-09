#!/usr/bin/env bash
# OpenSSL-only provider tests (no liboqs). Blocking CI path; also usable locally.
# Usage: OPENSSL_DIR=<prefix of OpenSSL in [3.5.0,3.6.0) or [4.0.0,4.2.0)> scripts/ci-provider-openssl.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# macOS resolves shared libraries through DYLD_LIBRARY_PATH.
export DYLD_LIBRARY_PATH="$OPENSSL_DIR/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
# The CLI interop tests shell out to `openssl`; use the same installation the provider links against.
export PATH="$OPENSSL_DIR/bin:$PATH"

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
exec > >(tee "$log") 2>&1

step() { echo; echo "==> $*"; "$@"; }

step cargo test -p nokitty-core --locked
# --include-ignored runs the tests that require OpenSSL >= 3.5 at runtime.
step cargo test -p nokitty-openssl --locked -- --include-ignored
# Facade and CLI against the real provider: enforcement path, negative tests, `openssl` CLI interop.
step cargo test -p nokitty --locked -- --include-ignored
step cargo test -p nokitty-cli --locked -- --include-ignored
# The facade examples (crates/nokitty/examples) need OpenSSL >= 3.5 at runtime, so they run here.
for ex in mldsa_sign_verify mlkem_roundtrip aes_gcm_seal_open custom_policy_deny; do
  step cargo run -p nokitty --locked --example "$ex"
done
# Fail on false green: every test in scripts/mandatory-tests.txt must have run and passed.
sync; sleep 1
step bash scripts/check-mandatory-tests.sh "$log"
echo
echo "ci-provider-openssl.sh: all steps passed"

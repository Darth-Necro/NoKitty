#!/usr/bin/env bash
# Run the provider, facade and CLI tests, including the ones that need OpenSSL >= 3.5, under
# AddressSanitizer. Targets the FFI boundary in crates/nokitty-openssl/src/ffi
# (docs/security/UNSAFE_INVENTORY.md; PROVIDER_REQUIREMENTS.md NK-PROV-014).
#
# OpenSSL itself is not instrumented, so ASan checks Rust-side accesses: buffers passed to and
# returned from libcrypto, lifetimes of parameter arrays, and use-after-free of Rust-owned memory.
#
# Usage: OPENSSL_DIR=<OpenSSL 3.5.x or 4.0/4.1 prefix> [NIGHTLY=nightly-YYYY-MM-DD] scripts/ci-asan.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
toolchain="+${NIGHTLY:-nightly}"
target="$(rustc "$toolchain" -vV | sed -n 's/^host: //p')"

export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$OPENSSL_DIR/bin:$PATH"
export RUSTFLAGS="-Zsanitizer=address -Cdebuginfo=1"
# Leak detection is on. Any report, leak or memory error, fails the run.
export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:detect_stack_use_after_return=1:strict_string_checks=1"

# A separate target directory keeps instrumented artifacts out of the normal build cache. --target
# is required so that build scripts and proc macros are not instrumented. Doctests are skipped
# because rustdoc does not receive RUSTFLAGS.
for pkg in nokitty-core nokitty-openssl nokitty nokitty-cli; do
  echo
  echo "==> ASan: $pkg"
  cargo "$toolchain" test -p "$pkg" --locked --target "$target" --target-dir target/asan \
    --lib --tests -- --include-ignored
done
echo
echo "ci-asan.sh: all packages passed under AddressSanitizer"

#!/usr/bin/env bash
# Run the provider and facade tests, including the multi-threaded stress tests in
# crates/nokitty/tests/concurrency.rs and the ones that need OpenSSL >= 3.5, under ThreadSanitizer.
# Targets the `unsafe impl Send/Sync` declarations in crates/nokitty-openssl/src/ffi/mod.rs
# (docs/security/UNSAFE_INVENTORY.md; PROVIDER_REQUIREMENTS.md NK-PROV-014).
#
# The standard library is rebuilt with the sanitizer (-Zbuild-std) so that std's own synchronization
# is visible to TSan. OPENSSL_DIR should point at a libcrypto that is itself built with
# -fsanitize=thread by clang (scripts/ci-build-openssl.sh with CC=clang and
# CONFIGURE_EXTRA="-fsanitize=thread -g -O1"); an uninstrumented libcrypto hides its internal locking
# and memory accesses from TSan, so races inside OpenSSL would not be reported. The script refuses an
# uninstrumented libcrypto unless TSAN_ALLOW_UNINSTRUMENTED_OPENSSL=1 is set, and then says so.
#
# Suppressions: scripts/tsan-suppressions.txt. Every entry carries its justification; there are no
# blanket suppressions.
#
# Usage: OPENSSL_DIR=<TSan-instrumented OpenSSL 3.5.x or 4.0/4.1 prefix>
#        [NIGHTLY=nightly-YYYY-MM-DD] scripts/ci-tsan.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
toolchain="+${NIGHTLY:-nightly}"
target="$(rustc "$toolchain" -vV | sed -n 's/^host: //p')"

libcrypto="$OPENSSL_DIR/lib/libcrypto.so"
# An instrumented shared library calls the TSan runtime on every function entry; the runtime itself
# (and __tsan_init) lives in the executable. Captured into a variable: `nm | grep -q` under pipefail
# can fail on SIGPIPE.
dynsyms="$(nm -D "$libcrypto" 2>/dev/null || true)"
if grep -q ' U __tsan_func_entry$' <<<"$dynsyms"; then
  echo "ci-tsan.sh: $libcrypto is ThreadSanitizer-instrumented"
elif [ "${TSAN_ALLOW_UNINSTRUMENTED_OPENSSL:-}" = "1" ]; then
  echo "ci-tsan.sh: WARNING: $libcrypto is NOT instrumented; races inside OpenSSL are not observable"
else
  echo "ci-tsan.sh: $libcrypto is not ThreadSanitizer-instrumented." >&2
  echo "Build one with: CC=clang CONFIGURE_EXTRA=\"-fsanitize=thread -g -O1\" scripts/ci-build-openssl.sh ..." >&2
  echo "or set TSAN_ALLOW_UNINSTRUMENTED_OPENSSL=1 to run with reduced coverage." >&2
  exit 1
fi

export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$OPENSSL_DIR/bin:$PATH"
export RUSTFLAGS="-Zsanitizer=thread -Cdebuginfo=1"
# Any report fails the run. history_size raises the per-thread access history so reports include
# both stacks.
# Symbolized stacks (and suppressions that name globals) need llvm-symbolizer. It must not inherit
# LD_LIBRARY_PATH, or it loads the instrumented libcrypto and fails with "undefined symbol
# __tsan_func_entry", so it is run through a wrapper that clears it. The wrapper's name must start
# with llvm-symbolizer for the runtime to speak the LLVM protocol to it.
symbolizer=""
if real_symbolizer="$(command -v llvm-symbolizer || command -v llvm-symbolizer-18)"; then
  symdir="$(mktemp -d)"
  trap 'rm -rf "$symdir"' EXIT
  printf '#!/bin/sh\nunset LD_LIBRARY_PATH\nexec %s "$@"\n' "$real_symbolizer" > "$symdir/llvm-symbolizer"
  chmod +x "$symdir/llvm-symbolizer"
  symbolizer="$symdir/llvm-symbolizer"
else
  echo "ci-tsan.sh: WARNING: llvm-symbolizer not found; reports will be unsymbolized and suppressions that name globals will not match" >&2
fi
export TSAN_OPTIONS="${symbolizer:+external_symbolizer_path=$symbolizer:}halt_on_error=1:abort_on_error=1:print_suppressions=1:second_deadlock_stack=1:history_size=4:suppressions=$PWD/scripts/tsan-suppressions.txt"

# A separate target directory keeps instrumented artifacts out of the normal build cache. --target is
# required with -Zbuild-std. The CLI is not included: it is single-threaded.
for pkg in nokitty-openssl nokitty; do
  echo
  echo "==> TSan: $pkg"
  cargo "$toolchain" test -Zbuild-std -p "$pkg" --locked --target "$target" --target-dir target/tsan \
    --lib --tests -- --include-ignored
done
echo
echo "ci-tsan.sh: all packages passed under ThreadSanitizer"

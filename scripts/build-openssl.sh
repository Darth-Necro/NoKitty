#!/usr/bin/env bash
# Builds the pinned OpenSSL release required by nokitty-openssl (>= 3.5) from upstream source.
#
# The packaged system OpenSSL on ubuntu-24.04 is 3.0.x and is rejected by the provider
# (see docs/development/OPENSSL_INTEGRATION.md). This script builds a shared library into
# PREFIX and verifies the source revision before building.
#
# Usage: PREFIX=/path/to/prefix bash scripts/build-openssl.sh
# Output: $PREFIX/bin/openssl and $PREFIX/lib/libcrypto.so.3 (libdir is forced to "lib").
set -euo pipefail

readonly OPENSSL_TAG="openssl-3.5.10"
# Peeled commit of the annotated tag above, resolved with `git ls-remote` on 2026-12-04.
readonly OPENSSL_COMMIT="938b2b47eb2a7c2d12fd0f23aa14b560249883ca"
readonly REPO_URL="https://github.com/openssl/openssl"

: "${PREFIX:?set PREFIX to the install directory}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git clone --quiet --depth 1 --branch "$OPENSSL_TAG" "$REPO_URL" "$work/openssl"
actual="$(git -C "$work/openssl" rev-parse HEAD)"
if [[ "$actual" != "$OPENSSL_COMMIT" ]]; then
  echo "build-openssl: tag $OPENSSL_TAG resolved to $actual, expected $OPENSSL_COMMIT" >&2
  exit 1
fi

cd "$work/openssl"
./Configure --prefix="$PREFIX" --openssldir="$PREFIX/ssl" --libdir=lib shared no-tests
make -j"$(nproc)"
make install_sw

version="$(LD_LIBRARY_PATH="$PREFIX/lib" "$PREFIX/bin/openssl" version)"
echo "build-openssl: installed $version to $PREFIX"
case "$version" in
  "OpenSSL 3.5."* | "OpenSSL 3.6."* | "OpenSSL 4."*) ;;
  *)
    echo "build-openssl: installed version does not satisfy >= 3.5: $version" >&2
    exit 1
    ;;
esac

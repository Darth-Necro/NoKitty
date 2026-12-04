#!/usr/bin/env bash
# Reproducible native provider build (Linux x86-64, verified on Ubuntu 24.04, gcc 13.3, cmake 3.28, ninja 1.11).
# Usage: NK_PREFIX=$HOME/nokitty-prefix ./tools/build_providers.sh
# Produces: $NK_PREFIX/openssl-4.1.1  and  $NK_PREFIX/liboqs-0.16.0-STD
# Pins are verified by commit SHA after clone; a moved tag aborts the build.
set -euo pipefail
: "${NK_PREFIX:?set NK_PREFIX to an install root}"
: "${NK_WORK:=$(mktemp -d)}"
JOBS="${JOBS:-$(nproc)}"
OSSL_TAG=openssl-4.1.1;  OSSL_SHA=e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39
OQS_TAG=0.16.0;          OQS_SHA=5a1a854b0dc9f2141bdc771c555ee60c37950183
export GIT_LFS_SKIP_SMUDGE=1

clone() { # url tag sha dir
  git clone --depth 1 --branch "$2" "$1" "$4"
  [ "$(git -C "$4" rev-parse HEAD)" = "$3" ] || { echo "SHA mismatch for $2" >&2; exit 1; }
}

clone https://github.com/openssl/openssl "$OSSL_TAG" "$OSSL_SHA" "$NK_WORK/openssl"
( cd "$NK_WORK/openssl"
  ./Configure --prefix="$NK_PREFIX/openssl-4.1.1" --libdir=lib shared
  make -j"$JOBS"
  make install_sw install_ssldirs )

clone https://github.com/open-quantum-safe/liboqs "$OQS_TAG" "$OQS_SHA" "$NK_WORK/liboqs"
# STD = only NIST-standardized algorithms (plus Falcon, which liboqs groups with STD); OQS_USE_OPENSSL=OFF keeps
# liboqs independent of any OpenSSL (its own SHA-2/SHA-3/AES); DIST_BUILD = runtime CPU dispatch (portable binary).
cmake -S "$NK_WORK/liboqs" -B "$NK_WORK/oqs-build" -GNinja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ALGS_ENABLED=STD -DOQS_DIST_BUILD=ON -DCMAKE_INSTALL_PREFIX="$NK_PREFIX/liboqs-0.16.0-STD"
cmake --build "$NK_WORK/oqs-build" -j"$JOBS"
cmake --install "$NK_WORK/oqs-build"
echo "OPENSSL_DIR=$NK_PREFIX/openssl-4.1.1"
echo "NK_LIBOQS_DIR=$NK_PREFIX/liboqs-0.16.0-STD"

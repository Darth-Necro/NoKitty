#!/usr/bin/env bash
# Builds the pinned liboqs 0.16.0 (STD, dynamic, OQS_USE_OPENSSL=OFF) for the non-blocking research job.
# Tag is cloned over HTTPS and the commit verified; flags as in research/provider-probes/tools/build_providers.sh.
# Usage: scripts/ci-build-liboqs.sh <install-prefix>
set -euo pipefail
prefix="${1:?install prefix}"
tag=0.16.0
sha=5a1a854b0dc9f2141bdc771c555ee60c37950183
jobs="${JOBS:-$(nproc)}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GIT_LFS_SKIP_SMUDGE=1
git clone --depth 1 --branch "$tag" https://github.com/open-quantum-safe/liboqs "$work/liboqs"
actual="$(git -C "$work/liboqs" rev-parse HEAD)"
if [ "$actual" != "$sha" ]; then
  echo "SHA mismatch for $tag: expected $sha, got $actual" >&2
  exit 1
fi
cmake -S "$work/liboqs" -B "$work/oqs-build" -GNinja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ALGS_ENABLED=STD -DOQS_DIST_BUILD=ON -DCMAKE_INSTALL_PREFIX="$prefix"
cmake --build "$work/oqs-build" -j"$jobs"
cmake --install "$work/oqs-build"

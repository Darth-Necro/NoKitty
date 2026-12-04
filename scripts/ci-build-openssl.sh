#!/usr/bin/env bash
# Builds a pinned OpenSSL from source for CI. The tag is cloned over HTTPS and the resulting commit is
# verified against the expected SHA; a moved tag aborts. Same configure line as
# research/provider-probes/tools/build_providers.sh.
# Usage: scripts/ci-build-openssl.sh <tag> <commit-sha> <install-prefix>
set -euo pipefail
tag="${1:?tag}"; sha="${2:?commit sha}"; prefix="${3:?install prefix}"
jobs="${JOBS:-$(nproc)}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git clone --depth 1 --branch "$tag" https://github.com/openssl/openssl "$work/openssl"
actual="$(git -C "$work/openssl" rev-parse HEAD)"
if [ "$actual" != "$sha" ]; then
  echo "SHA mismatch for $tag: expected $sha, got $actual" >&2
  exit 1
fi
cd "$work/openssl"
./Configure --prefix="$prefix" --libdir=lib shared
make -j"$jobs"
make install_sw install_ssldirs
# The binary has no rpath: without its own lib directory first it loads the system libssl/libcrypto
# (or none, for 4.x sonames) and fails.
LD_LIBRARY_PATH="$prefix/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$prefix/bin/openssl" version

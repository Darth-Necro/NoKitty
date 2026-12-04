#!/usr/bin/env bash
# Builds a pinned OpenSSL from the official release tarball. The tarball SHA-256 is pinned here by the
# caller and verified before extraction; a mismatch aborts. The upstream-published .sha256 for the same
# file is also fetched and compared, which detects corruption but not a compromised release origin.
# The OpenPGP signature (.asc) is NOT verified by this script (no trusted release key is provisioned).
# Usage: scripts/ci-build-openssl.sh <version> <tarball-sha256> <install-prefix>
set -euo pipefail
ver="${1:?version, e.g. 4.1.1}"; want="${2:?tarball sha256}"; prefix="${3:?install prefix}"
jobs="${JOBS:-$(nproc)}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
base="https://github.com/openssl/openssl/releases/download/openssl-$ver"
curl -fsSL --retry 3 -o "$work/openssl.tar.gz" "$base/openssl-$ver.tar.gz"
curl -fsSL --retry 3 -o "$work/openssl.sha256" "$base/openssl-$ver.tar.gz.sha256"
got="$(sha256sum "$work/openssl.tar.gz" | cut -d' ' -f1)"
if [ "$got" != "$want" ]; then
  echo "SHA-256 mismatch for openssl-$ver.tar.gz: expected $want, got $got" >&2
  exit 1
fi
published="$(cut -d' ' -f1 "$work/openssl.sha256")"
if [ "$published" != "$want" ]; then
  echo "pinned SHA-256 differs from upstream-published checksum ($published)" >&2
  exit 1
fi
tar -xzf "$work/openssl.tar.gz" -C "$work"
cd "$work/openssl-$ver"
./Configure --prefix="$prefix" --libdir=lib shared
make -j"$jobs"
make install_sw install_ssldirs
LD_LIBRARY_PATH="$prefix/lib" "$prefix/bin/openssl" version

#!/usr/bin/env bash
# Builds a pinned OpenSSL from the official release tarball. The tarball SHA-256 is pinned here by the
# caller and verified before extraction; a mismatch aborts. The upstream-published .sha256 for the same
# file is also fetched and compared, which detects corruption but not a compromised release origin.
# The detached OpenPGP signature (.asc) is verified against the OpenSSL release key, fetched by fingerprint
# from a key server and accepted only if its PRIMARY fingerprint equals the pinned value below. The pin was
# taken from the key server copy on 2026-12-04; it has not been cross-checked against openssl.org (not
# reachable from the build environment), so the signature proves the tarball matches that key, not that
# the key is OpenSSL's. Set VERIFY_ONLY=1 to stop after verification.
# Usage: scripts/ci-build-openssl.sh <version> <tarball-sha256> <install-prefix>
# Optional: CONFIGURE_EXTRA="<extra ./Configure arguments>" (default empty; used by scripts/ci-tsan.sh to
# build a ThreadSanitizer-instrumented libcrypto, e.g. CONFIGURE_EXTRA="-fsanitize=thread -g").
OPENSSL_RELEASE_KEY_PRIMARY_FPR="B146647E45A7B33947AB226B2A2C87D161692D40"
OPENSSL_RELEASE_SIGNING_SUBKEY="C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2"
set -euo pipefail
ver="${1:?version, e.g. 4.1.1}"; want="${2:?tarball sha256}"; prefix="${3:?install prefix}"
jobs="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu)}"
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
base="https://github.com/openssl/openssl/releases/download/openssl-$ver"
curl -fsSL --retry 3 -o "$work/openssl.tar.gz" "$base/openssl-$ver.tar.gz"
curl -fsSL --retry 3 -o "$work/openssl.sha256" "$base/openssl-$ver.tar.gz.sha256"
got="$(sha256 "$work/openssl.tar.gz")"
if [ "$got" != "$want" ]; then
  echo "SHA-256 mismatch for openssl-$ver.tar.gz: expected $want, got $got" >&2
  exit 1
fi
published="$(cut -d' ' -f1 "$work/openssl.sha256")"
if [ "$published" != "$want" ]; then
  echo "pinned SHA-256 differs from upstream-published checksum ($published)" >&2
  exit 1
fi
curl -fsSL --retry 3 -o "$work/openssl.tar.gz.asc" "$base/openssl-$ver.tar.gz.asc"
curl -fsSL --retry 3 -o "$work/release-key.asc" \
  "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$OPENSSL_RELEASE_SIGNING_SUBKEY"
export GNUPGHOME="$work/gnupg"; mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$work/release-key.asc" 2>/dev/null
primary="$(gpg --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10; exit}')"
if [ "$primary" != "$OPENSSL_RELEASE_KEY_PRIMARY_FPR" ]; then
  echo "release key primary fingerprint mismatch: got $primary" >&2
  exit 1
fi
status="$(gpg --batch --status-fd 1 --verify "$work/openssl.tar.gz.asc" "$work/openssl.tar.gz" 2>/dev/null || true)"
if ! grep -q '^\[GNUPG:\] GOODSIG ' <<<"$status" || \
   ! grep -q "^\[GNUPG:\] VALIDSIG .* $OPENSSL_RELEASE_KEY_PRIMARY_FPR\$" <<<"$status"; then
  echo "OpenPGP signature verification failed for openssl-$ver.tar.gz" >&2
  exit 1
fi
echo "verified: SHA-256 and OpenPGP signature (primary key $primary)"
[ -z "${VERIFY_ONLY:-}" ] || exit 0
tar -xzf "$work/openssl.tar.gz" -C "$work"
cd "$work/openssl-$ver"
# shellcheck disable=SC2086  # CONFIGURE_EXTRA is a deliberate word-split list of Configure arguments.
./Configure --prefix="$prefix" --libdir=lib shared ${CONFIGURE_EXTRA:-}
make -j"$jobs"
make install_sw install_ssldirs
LD_LIBRARY_PATH="$prefix/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
  DYLD_LIBRARY_PATH="$prefix/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" "$prefix/bin/openssl" version

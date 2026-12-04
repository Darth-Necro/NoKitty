#!/usr/bin/env bash
# OpenSSL-only provider tests (no liboqs). Blocking CI path; also usable locally.
# Usage: OPENSSL_DIR=<prefix of OpenSSL in [3.5.0,3.6.0) or [4.0.0,4.2.0)> scripts/ci-provider-openssl.sh
#
# Skipped-test detection: every step runs with --include-ignored, so any test reported as "ignored"
# is a mandatory test that did not run. The script fails if any such test exists.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

step() { echo; echo "==> $*"; "$@" 2>&1 | tee -a "$log"; }

step cargo test -p nokitty-core --locked
step cargo test -p nokitty-openssl --locked -- --include-ignored
step cargo test -p nokitty --locked -- --include-ignored
step cargo test -p nokitty-cli --locked -- --include-ignored

ignored_total="$(grep -oE '[0-9]+ ignored' "$log" | awk '{s+=$1} END {print s+0}')"
if [ "$ignored_total" -ne 0 ]; then
  echo "ci-provider-openssl.sh: $ignored_total mandatory test(s) were ignored and did not run" >&2
  exit 1
fi

echo
echo "ci-provider-openssl.sh: all steps passed (ignored tests reported: $ignored_total)"

#!/usr/bin/env bash
# Clean installation verification (GOAL 1 H-07): installs the CLI with the committed lockfile into a
# temporary root, then runs the installed binary from OUTSIDE the source tree through real workflows.
# Requires OPENSSL_DIR (OpenSSL in [3.5.0,3.6.0) or [4.0.0,4.2.0)); the same prefix must supply libcrypto at runtime.
# Usage: OPENSSL_DIR=<prefix> scripts/verify-install.sh
set -euo pipefail
src="$(cd "$(dirname "$0")/.." && pwd)"
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
root="$(mktemp -d)"; work="$(mktemp -d)"
trap 'rm -rf "$root" "$work"' EXIT

step() { echo; echo "==> $*"; }
expect_exit() { # <expected> <cmd...>
  local want="$1"; shift
  set +e; "$@" >"$work/out" 2>"$work/err"; local got=$?; set -e
  [ "$got" -eq "$want" ] || { echo "FAIL: expected exit $want, got $got: $*" >&2; cat "$work/err" >&2; exit 1; }
}

step "cargo install --locked (clean root)"
cargo install --path "$src/crates/nokitty-cli" --locked --root "$root" --force >/dev/null
N="$root/bin/nokitty"
[ -x "$N" ] || { echo "FAIL: installed binary missing" >&2; exit 1; }

cd "$work"   # outside the source tree
step "version, help, usage error"
expect_exit 0 "$N" --version; grep -q "0.1.0" "$work/out"
expect_exit 0 "$N" --help; grep -q "providers" "$work/out"
expect_exit 2 "$N" --no-such-flag

step "provider capability discovery reports the linked OpenSSL"
expect_exit 0 "$N" providers; grep -Eq "openssl" "$work/out"
grep -Eq "4\.1|3\.5|4\.0" "$work/out" || { echo "FAIL: provider report lacks a supported OpenSSL version" >&2; cat "$work/out" >&2; exit 1; }

step "digest known answer (sha-256 of 'abc')"
printf 'abc' > abc.txt
expect_exit 0 "$N" hash --alg sha-256 abc.txt
grep -q "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" "$work/out"

step "sign / verify, tamper and wrong-context rejection (exit 3)"
expect_exit 0 "$N" sign keygen --alg ml-dsa-65 --out-key k.pem --out-pub p.pem
[ "$(stat -c %a k.pem)" = "600" ] || { echo "FAIL: private key not mode 0600" >&2; exit 1; }
printf 'pot pie' > msg
expect_exit 0 "$N" sign create --key k.pem --context ctx --in msg --out sig
expect_exit 0 "$N" sign verify --alg ml-dsa-65 --pub p.pem --context ctx --in msg --sig sig
expect_exit 3 "$N" sign verify --alg ml-dsa-65 --pub p.pem --context other --in msg --sig sig
printf 'cat' > msg2
expect_exit 3 "$N" sign verify --alg ml-dsa-65 --pub p.pem --context ctx --in msg2 --sig sig
expect_exit 7 "$N" sign keygen --alg ml-dsa-65 --out-key k.pem --out-pub p2.pem   # refuses to overwrite

step "key file with group/world bits is refused (exit 7)"
cp k.pem loose.pem; chmod 0644 loose.pem
expect_exit 7 "$N" sign create --key loose.pem --context ctx --in msg --out sig2

step "KEM round trip: both sides derive the same secret"
expect_exit 0 "$N" kem keygen --alg ml-kem-768 --out-key kk.pem --out-pub kp.pem
expect_exit 0 "$N" kem encapsulate --pub kp.pem --out-ct ct --out-secret s1
expect_exit 0 "$N" kem decapsulate --key kk.pem --in-ct ct --out-secret s2
cmp s1 s2 || { echo "FAIL: shared secrets differ" >&2; exit 1; }
[ "$(stat -c %s s1)" = "32" ]

step "malformed inputs fail closed (exit 7)"
head -c 10 kp.pem > bad.pem
expect_exit 7 "$N" kem encapsulate --pub bad.pem --out-ct ct2 --out-secret s3
echo
echo "verify-install.sh: all steps passed"

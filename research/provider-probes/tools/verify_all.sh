#!/usr/bin/env bash
# Runs the full provider verification gate. Requires OPENSSL_DIR and NK_LIBOQS_DIR (see build_providers.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPENSSL_DIR:?}" "${NK_LIBOQS_DIR:?}"
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo doc --no-deps --locked
cargo build --release --locked
./target/release/provider-probe probe | tail -1

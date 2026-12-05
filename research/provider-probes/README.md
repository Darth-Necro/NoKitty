# NoKitty provider probes (research / development utility)

**Not a production cryptographic library.** Executable evidence about what OpenSSL (≥3.5) and liboqs can do, kept in
a standalone Cargo package so it does not compete with the repository's primary workspace. See
`docs/development/PROVIDER_*.md` for findings and `evidence/` for captured outputs.

```bash
# 1. native providers (SHA-pinned, Linux x86-64)
NK_PREFIX=$HOME/nokitty-prefix ./tools/build_providers.sh
# 2. gate
export OPENSSL_DIR=$HOME/nokitty-prefix/openssl-4.1.1 NK_LIBOQS_DIR=$HOME/nokitty-prefix/liboqs-0.16.0-STD
./tools/verify_all.sh                      # fmt, clippy -D warnings, tests, docs, release build, probe summary
./target/release/provider-probe capabilities | probe | bench
./tools/short_sig_experiment.sh ./target/release/provider-probe   # liboqs SLH-DSA short-signature finding (F1), child processes
# F1 bound re-check (C, links liboqs directly): see the header of ./tools/short_sig_guard_page.c; evidence/short-sig-guard-page.txt
```

| Path | Purpose |
|---|---|
| `src/ossl.rs`, `src/oqs.rs` | the only `unsafe` code; every block carries a `SAFETY` justification |
| `src/probes.rs` | probe suite; categories: Capability, SelfConsistency, KnownAnswer, Interop, Negative, Observation |
| `src/secret.rs`, `src/error.rs` | prototype secret container and error taxonomy (proposals for architecture review) |
| `fixtures/kat_subset.txt` | provenance-tagged third-party vectors; regenerate with `tools/extract_vectors.py` |
| `evidence/` | captured CLI output, probe log, benchmark, valgrind summary, license/dependency listings |

Rules: deterministic seeds/entropy exist only for known-answer tests; no secrets are printed; nothing here selects a default
algorithm; liboqs is research-only. Unsupported platforms: everything except the Linux x86-64 configuration documented in the findings.

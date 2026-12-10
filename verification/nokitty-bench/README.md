# nokitty-bench

Criterion benchmarks of the `nokitty` facade against direct provider-contract calls (ML-KEM-768,
ML-DSA-65, AES-256-GCM). It is a standalone workspace with its own `Cargo.lock`, like `fuzz/`, so that
criterion's dependencies never enter the product lockfile, which
`dependency_policy.rs::no_serialization_or_logging_dependency_in_the_product_graph` checks.

```bash
export OPENSSL_DIR=<OpenSSL 3.5.x prefix> LD_LIBRARY_PATH=<prefix>/lib
cargo bench --locked                 # measure; results in target/criterion/
cargo bench --locked -- --test       # run each benchmark once (what CI does, in the asan job)
```

Recorded results and the machine they come from: [RESULTS.md](RESULTS.md).

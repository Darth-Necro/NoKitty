# Benchmark results

These are local measurements, not product claims. They show how much the facade adds on top of
direct provider-contract calls; they say nothing about OpenSSL's absolute performance on other machines.

## How they were produced

```bash
cd verification/nokitty-bench
export OPENSSL_DIR=<OpenSSL 3.5.10 prefix> LD_LIBRARY_PATH=<prefix>/lib
cargo bench --locked
```

- Bench: `benches/facade_vs_provider.rs`, criterion 0.8.2 (default features off; `cargo_bench_support`),
  default sampling (100 samples, 3 s warm-up, 5 s measurement per benchmark).
- "facade": `nokitty::Context` with the built-in default policy. Each call evaluates the policy, checks
  lengths, key state and key-handle ownership, and for AES-GCM reserves the invocation budget.
- "provider": the same operation through the provider contract (`Provider::kem()` and so on), with a
  `Grant` the same policy issued once, before the timed loop.
- Messages and plaintexts are 1024 bytes. The ML-DSA signature context is `b"bench"`.

## Machine (2026-12-09)

| Item | Value |
|---|---|
| CPU | Intel(R) Xeon(R) Processor @ 2.10GHz, 4 vCPUs, 1 thread per core, KVM guest (`lscpu`) |
| Kernel | 6.18.44-fc-v1422 (`uname -r`) |
| Rust | rustc 1.97.0 (2d8144b78 2026-07-07) |
| OpenSSL | 3.5.10 (`openssl version`: `OpenSSL 3.5.10 1 Dec 2026`), built by `scripts/ci-build-openssl.sh` |

The machine is a shared cloud VM. Other tenants' load is not controlled, and CPU frequency scaling
is not pinned.

## Medians

Median and its 95 % confidence interval, from `target/criterion/<group>/<bench>/new/estimates.json`.

| Operation | Facade median (95 % CI) | Provider median (95 % CI) | Facade − provider |
|---|---|---|---|
| ML-KEM-768 keygen | 65.89 µs (63.44–67.99) | 62.64 µs (61.47–63.72) | +3.25 µs |
| ML-KEM-768 encapsulate | 22.21 µs (22.03–22.35) | 21.72 µs (21.53–22.62) | +0.49 µs |
| ML-KEM-768 decapsulate | 37.95 µs (36.81–39.23) | 33.79 µs (33.58–34.19) | +4.16 µs |
| ML-DSA-65 keygen | 207.31 µs (201.01–219.59) | 195.97 µs (192.69–199.95) | +11.34 µs |
| ML-DSA-65 sign, 1 KiB | 936.02 µs (906.27–975.88) | 997.99 µs (956.04–1049.61) | −61.97 µs |
| ML-DSA-65 verify, 1 KiB | 173.71 µs (172.31–174.46) | 172.61 µs (171.86–173.41) | +1.10 µs |
| AES-256-GCM seal, 1 KiB | 1.791 µs (1.648–1.996) | 1.078 µs (1.068–1.089) | +0.713 µs |
| AES-256-GCM open, 1 KiB | 1.122 µs (1.108–1.152) | 0.967 µs (0.954–0.989) | +0.155 µs |

## Reading the numbers

- Where the two confidence intervals overlap (ML-KEM-768 keygen and encapsulate, ML-DSA-65 sign and
  verify), this run does not resolve a difference. The negative ML-DSA-65 sign difference is inside run-to-run noise:
  ML-DSA signing has a variable number of rejection-sampling iterations, and the VM is shared.
- The intervals do not overlap for AES-256-GCM seal (+0.71 µs), AES-256-GCM open (+0.16 µs),
  ML-KEM-768 decapsulate (+4.2 µs) and ML-DSA-65 keygen (+11.3 µs). For AES-GCM, this is the facade's fixed per-call work relative to
  a 1 KiB operation that itself takes about 1 µs.
- One run on one machine. Repeat runs, or a different machine, will give different absolute values.

## Not measured

Streaming hashing, HKDF, key import and export, PEM, policy evaluation alone, multi-threaded
throughput, and any message size other than 1 KiB.

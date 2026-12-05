# Provider Verification Record

Categories are reported separately and are **not interchangeable**: compilation ≠ functional success ≠ self-consistency ≠ known-answer ≠ cross-provider interoperability ≠ security-property testing ≠ independent security validation.
**No independent security validation, FIPS validation or third-party cryptographic review exists for any code here.**

## 1. Environment and commit

| Item | Value |
|---|---|
| Probe code commit (clean tree) | `846492fc2ebd7b06a458fc460572ec7355583f2463929a8e611338a7505aea69` (branch `claude/wizardly-heisenberg-2tp155`; parent: none — repository was empty) |
| Working directory | `/home/user/NoKitty/research/provider-probes` |
| Host | Linux 6.18.44, Ubuntu 24.04.5, x86-64 Xeon @2.1 GHz (AVX-512), 4 vCPU |
| Toolchain | rustc/cargo 1.97.0, gcc 13.3.0, cmake 3.28.3, ninja 1.11.1 |
| Providers (built by `tools/build_providers.sh`, SHA-verified) | OpenSSL 4.1.1 `e6d19b7e…`, liboqs 0.16.0 `5a1a854b…` (`STD`, `OQS_USE_OPENSSL=OFF`, `DIST_BUILD`) |
| Extra providers | OpenSSL 3.5.10 (manual build, same configure minus `enable-fips`); liboqs `All` build (capability comparison); static liboqs (link matrix) |

## 2. Gate commands (exit statuses; raw capture: `research/provider-probes/evidence/gate-run.txt`)

The shared Cargo workspace did not exist, so workspace-wide commands were run per package (`--workspace` is equivalent for a single-package root).

| Command | Exit | Result |
|---|---|---|
| `cargo fmt --all -- --check` | 0 | clean |
| `cargo check --all-targets --locked` | 0 | compiles |
| `cargo clippy --all-targets --locked -- -D warnings` | 0 | no warnings; `undocumented_unsafe_blocks=deny`, `unsafe_op_in_unsafe_fn=deny` enforced |
| `cargo test --locked` | 0 | 2 tests pass (`all_probes_pass`: whole suite incl. ≥40 KAT and ≥24 interop passes asserted; `secret_is_redacted`) |
| `cargo doc --no-deps --locked` | 0 | builds |
| `tools/verify_all.sh` (fmt+clippy+test+doc+release build+probe) | 0 | `TOTAL 187 PASS 178 FAIL 0 OBSERVED 9 SKIPPED 0` |
| `provider-probe probe` vs OpenSSL **4.1.1** | 0 | 178 PASS / 0 FAIL / 9 OBSERVED (`evidence/probe-run.txt`) |
| `provider-probe probe` vs OpenSSL **3.5.10** | 0 | 178 PASS / 0 FAIL / 9 OBSERVED (`evidence/probe-run-openssl-3.5.10.txt`) |
| `tools/build_providers.sh` end-to-end into a fresh prefix | 0 | both providers built; `tools/verify_all.sh` then passed against that prefix |
| `valgrind --leak-check=full` over `probe` (debug build) | 0 | 0 errors; run at the commit above and (earlier) on a functionally identical build — §4 |

Tests are executable and meaningful: removing a provider call or weakening a check fails `all_probes_pass`; the suite asserts minimum KAT/interop counts so it cannot silently shrink.

## 3. Evidence by category (counts from `evidence/probe-run.txt`)

| Category | PASS | Notes |
|---|---|---|
| Capability | 46 | per-algorithm availability and versions; no authorization implied |
| Self-consistency | 18 | round-trips; **prove nothing about standards conformance** |
| Known-answer | 56 | ACVP / BoringSSL / RFC / NIST-derived vectors from `fixtures/kat_subset.txt` |
| Interoperability | 27 | raw encodings only |
| Negative | 31 | tamper, length, malformed key, implicit rejection, lifecycle |
| Observation | 9 (OBSERVED) | recorded, not asserted |
| **Total** | **178 PASS + 9 OBSERVED = 187** | 0 FAIL, 0 SKIPPED |

(Exact per-probe lines: `evidence/probe-run.txt`; regenerate with `./target/release/provider-probe probe`.)

## 4. Memory-safety evidence

* Run 1 (earlier build, same probe logic): `valgrind-exit=0`, `ERROR SUMMARY: 0 errors`, definitely/indirectly/possibly lost = 0 bytes, still-reachable 423,661 B (OpenSSL process-global state) — `evidence/valgrind-memcheck-stderr.txt`.
* Run 2 at commit `846492fc…` (clean tree, debug build, `--show-leak-kinds=definite,indirect,possible`): `valgrind-exit=0`, `ERROR SUMMARY: 0 errors`, see `evidence/valgrind-memcheck-stderr-final.txt` for the leak summary lines.
* Not run: AddressSanitizer, Miri (cannot cross FFI), fuzzing, constant-time analysis (dudect/ctgrind), thread-sanitizer.

## 5. Reproduction

```bash
NK_PREFIX=$HOME/nk ./research/provider-probes/tools/build_providers.sh          # prints OPENSSL_DIR / NK_LIBOQS_DIR
export OPENSSL_DIR=$HOME/nk/openssl-4.1.1 NK_LIBOQS_DIR=$HOME/nk/liboqs-0.16.0-STD
research/provider-probes/tools/verify_all.sh
cd research/provider-probes && python3 -I tools/extract_vectors.py <openssl-4.1.1-checkout> /tmp/kat.txt && diff /tmp/kat.txt fixtures/kat_subset.txt   # fixture regeneration
```

## 6. Limitations of this evidence

* Single platform (Linux x86-64, AVX-512 host). AArch64/macOS/Windows untested; **no support is claimed**.
* Single-threaded; no concurrency verification.
* Self-consistency and interoperability tests cannot detect an algorithm bug shared by both providers (note: OpenSSL and liboqs derive from independent implementations: OpenSSL's own code vs mlkem-native/mldsa-native/slhdsa-c — shared-bug probability is reduced, not eliminated; KATs are the independent anchor).
* KAT coverage is a first-record-per-algorithm subset, not the full ACVP set.
* Performance data is preliminary (shared VM; OpenSSL per-call context allocation included).
* Timing/constant-time properties of either provider were not measured.

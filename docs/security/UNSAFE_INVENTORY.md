# Unsafe Code Inventory

Maintained by Agent 02 under `docs/development/OPUS_TO_SONNET_CONTRACT.md` §7. Counts were taken from the
source at the commit that introduced the crates (`grep -c 'unsafe {'`, `unsafe impl`, `unsafe extern`).
Every `unsafe` block carries a `// SAFETY:` comment; `clippy::undocumented_unsafe_blocks = deny` enforces it and
`cargo clippy -- -D warnings` passes for both crates.

| Crate | Location | `unsafe {}` blocks | `unsafe impl` | `unsafe extern` | Purpose |
|---|---|---|---|---|---|
| `nokitty-core` | none | 0 | 0 | 0 | No unsafe code (workspace `unsafe_code = "deny"` holds with no exception). |
| `nokitty-openssl` | `src/ffi/mod.rs` only | 60 | 5 | 1 | Calls into libcrypto through `openssl-sys` and eight hand-declared functions. |
| `nokitty-oqs` (standalone) | `src/ffi.rs` only | 15 | 4 | 1 | Calls into liboqs through hand-declared functions; mirrors the prefix of `OQS_KEM` and `OQS_SIG`. |

`unsafe` is enabled only by `#![allow(unsafe_code)]` at the top of those two modules; every other module in the
three crates is under the workspace `deny` (and `nokitty-oqs`'s own `deny`).

Test code: `crates/nokitty-core/tests/secret_zeroize.rs` is a second test-only exception (`#![allow(unsafe_code)]`; 3 `unsafe {}` expressions: one volatile-read helper and two in-place drops of a `ManuallyDrop` slot; no `unsafe extern`). `crates/nokitty-openssl/tests/fork_safety.rs` is a test-only exception (not shipped in the library). It carries
`#![allow(unsafe_code)]` and declares libc `fork`, `pipe`, `read`, `write`, `waitpid`, `alarm` and `_exit` by hand to
exercise contract assumption C-4; it has 7 `unsafe {}` expressions and 1 `unsafe extern`.

## Hand-declared foreign functions (not exported by `openssl-sys 0.9.118`)

`EVP_PKEY_CTX_new_from_pkey`, `OSSL_PARAM_construct_utf8_string`, `RAND_bytes_ex`, `OPENSSL_version_major`,
`OPENSSL_version_minor`, `OPENSSL_version_patch`, `EVP_DigestSignInit_ex`, `EVP_DigestVerifyInit_ex`.
Signatures were written from the OpenSSL 3.5/4.x headers and are exercised by the test suites on 3.5.10 and
4.1.1. A signature typo would be undefined behavior that a test may not catch: each declaration needs
header-level review by Agent 03 (coordination item C-6).

## `unsafe impl Send/Sync`

| Type | Claim | Evidence | Gap |
|---|---|---|---|
| `LibCtx` (OpenSSL) | `OSSL_LIB_CTX` is safe to share across threads once built | OpenSSL documentation (library contexts are thread-safe); 8 threads x 50 verifications in `concurrent_use_of_shared_keys` | no ThreadSanitizer run |
| `Pkey` (OpenSSL) | immutable `EVP_PKEY` is safe to use concurrently | same test | same |
| `Digest` (OpenSSL) | moved between threads, never shared (`Send` only) | construction only | none beyond review |
| `Kem`, `Sig` (liboqs) | immutable function tables | liboqs sources | not exercised concurrently |

## Not performed

AddressSanitizer, Miri (cannot cross FFI), fuzzing and Valgrind over these two crates. The earlier Valgrind run
(`research/provider-probes/evidence/valgrind-memcheck-stderr-final.txt`) covered the research probe code, not
these crates.

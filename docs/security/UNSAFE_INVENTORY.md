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
Header-level review (coordination item C-6) is recorded in [FFI_REVIEW.md](FFI_REVIEW.md): each declaration was
compared with the installed OpenSSL 4.1.1 and 3.5.10 headers and accepted by a C compiler against them (header file
and line per declaration). Result: all eight match. The same document reviews the `nokitty-oqs` externs and the
`OQS_KEM` / `OQS_SIG` struct-prefix mirrors against the liboqs 0.16.0 headers (match; one argument-value defect,
the empty context pointer, fixed). The review is an automated-agent review plus compiler evidence; it is not an
independent human review.

Counts were re-taken after the review changes: the number of `unsafe {` lines, `unsafe impl` and `unsafe extern`
in each module is unchanged (60/5/1 and 15/4/1); the review added only safe code and tests.

## `unsafe impl Send/Sync`

| Type | Claim | Evidence | Gap |
|---|---|---|---|
| `LibCtx` (OpenSSL) | `OSSL_LIB_CTX` is safe to share across threads once built | `doc/man7/ossl-guide-libraries-introduction.pod:126-127` ("it is always safe to use an OSSL_LIB_CTX in multiple threads"); concurrency tests | no ThreadSanitizer run |
| `Pkey` (OpenSSL) | immutable `EVP_PKEY` is safe to use concurrently | only the general rule in `doc/man7/openssl-threads.pod` (non-modifying use is thread-safe); no page names `EVP_PKEY`. Tests: `concurrent_use_of_shared_keys` (verify) and `concurrent_sign_encapsulate_decapsulate_on_shared_keys` (sign, encapsulate, decapsulate on shared keys) | **unproven by documentation for `EVP_PKEY` specifically**; no ThreadSanitizer run |
| `Digest` (OpenSSL) | moved between threads, never shared (`Send` only) | construction only | none beyond review |
| `Kem`, `Sig` (liboqs) | immutable function tables | no header or documentation statement; liboqs 0.16.0 sources read (`OQS_KEM_new` allocates and fills a table, CPU detection uses `pthread_once`); `concurrent_use_of_shared_liboqs_keys` | **unproven by documentation**; supported by source reading for 0.16.0 only. Neither type is shared in practice (created and dropped per call) |

## Verification performed on these two crates

Valgrind memcheck (`--error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite`) over every test
binary of `nokitty-openssl` and `nokitty-oqs` (tests run with `--include-ignored`), against OpenSSL 4.1.1 and
3.5.10 with liboqs 0.16.0: 0 errors, 0 bytes definitely lost (see `FFI_REVIEW.md` section 7).

## Not performed

AddressSanitizer, ThreadSanitizer, Miri (cannot cross FFI) and fuzzing over these two crates.

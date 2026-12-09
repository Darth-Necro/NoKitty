# Unsafe Code Inventory

Maintained by Agent 02 under `docs/development/OPUS_TO_SONNET_CONTRACT.md` §7. Counts were taken from the
source at the commit that introduced the crates (`grep -c 'unsafe {'`, `unsafe impl`, `unsafe extern`).
Every `unsafe` block carries a `// SAFETY:` comment; `clippy::undocumented_unsafe_blocks = deny` enforces it and
`cargo clippy -- -D warnings` passes for both crates.

| Crate | Location | `unsafe {}` blocks | `unsafe impl` | `unsafe extern` | Purpose |
|---|---|---|---|---|---|
| `nokitty-core` | none | 0 | 0 | 0 | No unsafe code (workspace `unsafe_code = "deny"` holds with no exception). |
| `nokitty-openssl` | `src/ffi/mod.rs` only | 61 | 5 | 1 | Calls into libcrypto through `openssl-sys` and eight hand-declared functions. |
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
in each module is unchanged (60/5/1 and 15/4/1); the review added only safe code and tests. Recount on
2026-12-09 (`grep -c 'unsafe {' crates/nokitty-openssl/src/ffi/mod.rs`): 61 for `nokitty-openssl`, the same at
`main` `4307cba`; the earlier 60 was stale.

## `unsafe impl Send/Sync`

Nine in total: five in `nokitty-openssl` (operational) and four in `nokitty-oqs` (research, excluded from
the workspace). Each `nokitty-openssl` declaration carries a `// SAFETY:` comment that cites the OpenSSL
3.5.10 manual text it relies on. Sources, fetched from the `openssl-3.5.10` tag of
`https://github.com/openssl/openssl` (`raw.githubusercontent.com/openssl/openssl/openssl-3.5.10/<path>`) on
2026-12-09:

| Document | Path | SHA-256 |
|---|---|---|
| openssl-threads(7) | `doc/man7/openssl-threads.pod` | `7e43e5ae46ec42715979576250361ed8855f9c39f0d81797bbbb00ed7e439043` |
| ossl-guide-libraries-introduction(7) | `doc/man7/ossl-guide-libraries-introduction.pod` | `9b21ea1b5b75475b7bc4f6f0bff6f15498906dfb93e12467811adc189135b3cf` |
| OSSL_LIB_CTX(3) | `doc/man3/OSSL_LIB_CTX.pod` | `6df9470e884e75f00cb0d7e59cffb86a1ef3e0e4b428eda22df95abef65e9651` |
| OPENSSL_init_crypto(3) | `doc/man3/OPENSSL_init_crypto.pod` | `a5651eb72e9bf52f35bbff5f2c3a4db7a41340ea687e7d00a785686ce5f802a1` |
| `crypto/initthread.c` | source | `28c8bbdbb59feb72fd7d4736d77f7f5490dc4990daa32b6135c0456eacbe7ba2` |
| `providers/common/bio_prov.c` | source | `57730951329da8661de7ce778fa4f3dd8742049385d44c4bbf17c8f9aff5eb6b` |

| Type | Claim | Documented basis (OpenSSL 3.5.10) | Dynamic evidence | Status |
|---|---|---|---|---|
| `LibCtx` `Send` + `Sync` | the private `OSSL_LIB_CTX` may be used from many threads; it is only passed to fetch and `*_new_from_*` functions after construction | ossl-guide-libraries-introduction(7) lines 126-127: "it is always safe to use an OSSL_LIB_CTX in multiple threads". OSSL_LIB_CTX(3): `OSSL_LIB_CTX_load_config` must not run concurrently; never called | TSan run B4 | documented |
| `Pkey` `Send` + `Sync` | an `EVP_PKEY` is never modified after construction; every operation uses a fresh per-call `EVP_PKEY_CTX`/`EVP_MD_CTX` | openssl-threads(7) DESCRIPTION: objects are thread-safe while the APIs used do not modify them; caches and reference counts are updated under locks; "two threads can calculate a signature using two different EVP_PKEY_CTX objects" | TSan run B4; `concurrent_operations_on_one_context_match_single_threaded_results` | **T-1**: general rule only; no page names `EVP_PKEY` |
| `Digest` `Send` (not `Sync`) | the `EVP_MD_CTX` is owned by one value and mutated through `&mut self` | openssl-threads(7): the same APIs "can usually be used simultaneously on different objects"; no thread affinity is documented | TSan run B4; `a_hasher_moved_between_threads_matches_the_one_shot_digest` | **T-2**: absence of thread affinity inferred from silence |
| `Kem`, `Sig` (liboqs, research) | immutable function tables | no header or documentation statement; liboqs 0.16.0 sources read (`OQS_KEM_new` allocates and fills a table, CPU detection uses `pthread_once`); `concurrent_use_of_shared_liboqs_keys` | none under TSan | **unproven by documentation**; not shared in practice (created and dropped per call); not in the operational build |

### Findings from the 2026-12-09 thread-safety work

| ID | Finding | Evidence | Resolution |
|---|---|---|---|
| T-1 | `Pkey: Sync` rests on the general rule in openssl-threads(7), not on a statement about `EVP_PKEY` | manual text above | Recorded; exercised under TSan. Not resolvable without an upstream documentation statement |
| T-2 | `Digest: Send` assumes no thread affinity, which the manual does not state | manual text above | Recorded; exercised under TSan with a `Hasher` moved across three threads |
| T-3 | **Defect (fixed).** Each `OpenSslProvider::initialize` created its own `OSSL_LIB_CTX` and freed it when the provider dropped. libcrypto keeps per-thread DRBGs per context and frees them at thread exit only while the context is alive; OPENSSL_init_crypto(3) asks for `OPENSSL_thread_stop_ex` on every thread that exits after the context is freed, which a library cannot do. Worker threads that outlived a `Context` leaked their DRBGs | LeakSanitizer: 23,565 bytes in 101 allocations for 4 threads (`EVP_RAND_CTX_new` and `aes_256_ecb_newctx` under `rand_new_drbg`), test `worker_threads_may_exit_after_the_context_is_dropped` | The provider now uses one process-wide private context that is never freed (`ffi::LibCtx::shared`). The same test passes under ASan with leak detection (B3) |
| T-4 | **Defect (fixed in NoKitty's use).** Loading the `default` provider runs `ossl_prov_bio_from_dispatch`, an unsynchronized check-then-set on ten process-global function pointers (`bio_prov.c`). Two provider loads into different contexts at once are a data race | TSan: "data race ... ossl_prov_bio_from_dispatch ... Location is global 'c_bio_vprintf'", from two `LibCtx::new` on two threads | Every provider load and unload made by `nokitty-openssl` is serialized by `ffi::PROVIDER_LOAD`. Loads by other code in the same process are outside NoKitty's control |
| T-5 | **Upstream defect (OpenSSL 3.5.10), not reachable from NoKitty's provider.** `ossl_init_thread_start` links a handler into the calling thread's list without the global lock (`initthread.c:435-436`), while `init_thread_deregister`, run when a provider is freed, edits every thread's list under that lock (`initthread.c:466`) | TSan: read in `init_thread_deregister` under mutex M0, previous write in `ossl_init_thread_start` | Not reachable through `OpenSslProvider` after T-3 (its context is never freed). Reached by two unit tests that deliberately free contexts; suppressed for those by name with justification (`scripts/tsan-suppressions.txt` S-2). Not reported upstream from this repository; that is the owner's decision |

## Verification performed on these two crates

Valgrind memcheck (`--error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite`) over every test
binary of `nokitty-openssl` and `nokitty-oqs` (tests run with `--include-ignored`), against OpenSSL 4.1.1 and
3.5.10 with liboqs 0.16.0: 0 errors, 0 bytes definitely lost (see `FFI_REVIEW.md` section 7).

## Not performed

Miri cannot cross the FFI boundary. Fuzzing does not reach these two crates (the fuzz targets are
`nokitty-core` decoders). ASan and TSan (B3, B4) cover the tests that exist, on Linux x86-64, against
OpenSSL 3.5.10 only; they do not cover OpenSSL 4.0/4.1, other platforms, or `nokitty-oqs`.

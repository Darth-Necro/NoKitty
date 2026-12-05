# Foreign-Function Interface Security

Status: PROPOSED (ADR-0101; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Applies to `nokitty-openssl` and `nokitty-oqs` only.

## 1. Binding decision

| Option | Decision | Evidence |
|---|---|---|
| `openssl` crate (rust-openssl) ≥ 0.10.79 with `cfg(ossl350)` | **Use** for key types, key generation, seed import/export, raw public key import, ML-DSA sign/verify with a context string, AES-GCM, digests and HKDF | 0.10.79 (2026-05-03) added `KeyType` constants for ML-KEM-512/768/1024 and ML-DSA-44/65/87, `PKey::private_key_from_seed`, `PKeyRef::seed_into`, `PKeyRef::is_a`, `PKey::{public,private}_key_from_raw_bytes_ex` and `PkeyCtxRef::set_context_string` (`openssl/CHANGELOG.md`). Latest is 0.10.82 / `openssl-sys` 0.9.118 (2026-11-01). |
| Owned minimal FFI through `openssl-sys` | **Use only** for `EVP_PKEY_encapsulate_init`, `EVP_PKEY_encapsulate`, `EVP_PKEY_decapsulate_init`, `EVP_PKEY_decapsulate`, and for any fetch that needs an `OSSL_LIB_CTX` plus property query not exposed safely | rust-openssl has no safe encapsulate/decapsulate wrapper. `openssl-sys` exposes the raw functions under `cfg(ossl300)` (`openssl-sys/src/handwritten/evp.rs`). |
| `openssl-src` (vendored build) | **Not for releases.** Allowed for developer convenience only, behind the feature `vendored-openssl`. | `openssl-src` 300.5.5+3.5.5 lags upstream 3.5.10; 400.x vendors 4.0.x. Release builds link a pinned, verified upstream build (`OPUS_TO_HAIKU_CONTRACT.md` H-3). The runtime version gate (`PROVIDER_CONTRACT.md` §3.1) applies to every build. |
| aws-lc-rs | Not used | It shares code lineage with liboqs, so it adds no code diversity. It is a second operational stack to audit. |
| RustCrypto `ml-kem` / `ml-dsa` | Not used operationally | Their READMEs state they have never been independently audited. They are candidates for the research laboratory only. |
| liboqs through `oqs` 0.11.0 | Not as bundled | It bundles liboqs 0.13.0. Link liboqs ≥ 0.16.0 explicitly (`PROVIDER_CONTRACT.md` §3.2). |

The workspace sets `unsafe_code = "deny"` (Agent 01, ADR-0001). **Exception granted** (ADR-0101): the
modules `nokitty-openssl/src/ffi/` and `nokitty-oqs/src/ffi/` may contain `#[allow(unsafe_code)]`.
No other module in any crate may. `nokitty-core`, `nokitty` and `nokitty-cli` use `#![forbid(unsafe_code)]`.

## 2. Requirements for every `unsafe` block

Each `unsafe` block MUST have a `// SAFETY:` comment (Agent 01 denies
`clippy::undocumented_unsafe_blocks`) that addresses each applicable item:

| Item | Requirement |
|---|---|
| Pointer validity | Every pointer is derived from a live Rust reference, or returned non-NULL by the same library. NULL returns are checked before any use. |
| Buffer length / capacity | Output buffers are sized from the **standard's** exact length (`sizes.rs`), not from a provider-reported length alone. After the call, the written length MUST equal the expected length, or the call is an `InternalProviderFailure`. |
| Two-call size queries | `EVP_PKEY_encapsulate(ctx, NULL, &ctlen, NULL, &sslen)` is followed by checks `ctlen == FIPS ct size` and `sslen == 32` before allocation. |
| Integer conversions | `usize`↔`size_t` are equal width on supported targets (compile-time assertion). `c_int` conversions use `try_from`, never `as`. |
| Overflow | Lengths are bounded by `RESOURCE_LIMITS.md` before any arithmetic |
| Initialization | No `MaybeUninit` reads. Output buffers are zero-initialized before being passed to native code. |
| Ownership | Every native allocation is wrapped immediately in an owning Rust type whose `Drop` calls the matching free. There is no manual free on any path. |
| Lifetime | Native objects borrowed from a Rust wrapper do not outlive it (`ForeignTypeRef` borrow rules) |
| Thread safety | No native object is shared mutably. `EVP_PKEY_CTX` and `EVP_CIPHER_CTX` are per-call and never stored. |
| Error state | The OpenSSL error queue is cleared after every failing call (`PROVIDER_CONTRACT.md` §6) |
| Callbacks | None. NoKitty registers no native callbacks in v0.1. |
| Secret memory | Native output buffers that receive secrets are `Secret`- or `Zeroizing`-owned before the call |
| Provider invariants | For ML-KEM: `EVP_PKEY_is_a(pkey, "ML-KEM-768")` (or the matching name) is checked against `KeyHandle::algorithm()` before each operation |

## 3. Review requirements

1. Every PR that adds or changes an `unsafe` block requires review by Agent 03 (or, later, an
   independent reviewer) and an entry in `nokitty-openssl/UNSAFE_INVENTORY.md`. Each entry lists the
   block's location, the function called, its preconditions, its postconditions and the tests that
   cover it.
2. Each `unsafe` function wrapper has:
   - at least one negative test (wrong-length input, wrong key type, a NULL-producing condition);
   - a resource-lifecycle test (create and drop in a loop; with `--features leak-check`, run under
     Valgrind or LeakSanitizer in CI, which is a nightly job per H-8).
3. The FFI module is fuzzed through the public API (`VERIFICATION_STRATEGY.md` Level 6).
4. Rust sanitizer support (ASan, LSan, MSan, TSan) requires the nightly toolchain (`-Zsanitizer`).
   Sanitizer jobs therefore run in a separate, non-blocking nightly workflow. OpenSSL is not built with MSan, so MSan
   findings in native code are not meaningful. MSan is excluded and the exclusion is documented.

## 4. Statement of limits

Rust's memory-safety guarantees end at the `extern "C"` boundary. A bug in OpenSSL or liboqs, or an
incorrect `SAFETY:` argument, can cause undefined behavior that no Rust tooling detects. NoKitty
does not claim memory safety for native code.

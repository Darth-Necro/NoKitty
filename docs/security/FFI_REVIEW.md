# FFI review: `nokitty-openssl` and `nokitty-oqs`

Scope: coordination item C-6 (`docs/development/OPUS_TO_SONNET_CONTRACT.md` section 20) and a memory-safety
review of both native-code boundaries. Reviewed files: `crates/nokitty-openssl/src/ffi/mod.rs`,
`crates/nokitty-openssl/src/lib.rs`, `crates/nokitty-oqs/src/ffi.rs`, `crates/nokitty-oqs/src/lib.rs`.

Status vocabulary follows `ACCEPTANCE.md`: nothing here is a claim of independent review or of formal
verification. Every verdict names the header text it rests on. A verdict is **matches** only where the
declaration was compared with the installed header and, in addition, a C compiler accepted the prototype
(method below).

## 1. Method and sources

Authoritative headers (installed prefixes used by `scripts/provider-verify.sh`):

* OpenSSL 4.1.1: `/root/nokitty-prefix/openssl-4.1.1/include/openssl/` (abbreviated `H41`)
* OpenSSL 3.5.10: `/root/nokitty-prefix/openssl-3.5.10/include/openssl/` (abbreviated `H35`)
* liboqs 0.16.0, standard build: `/root/nokitty-prefix/liboqs-0.16.0-STD/include/oqs/` (abbreviated `HQ`)

Documentation and implementation sources read (source trees under `/home/user/up/`): OpenSSL `doc/man7` and
`doc/man3` pages of the 4.1.1 tree (`openssl/`, `VERSION.dat` 4.1.1) and the 3.5 tree (`openssl-3.5/`),
liboqs 0.16.0 `src/` (`liboqs/`, tag `0.16.0`). The OpenSSL documentation was read from the source tree; the
installed prefixes contain headers and libraries only.

Compiler check. Each hand-written Rust `extern` was re-expressed as the C prototype its Rust types imply and
compiled against the real headers with `gcc -std=c11 -Wall -Werror -fsyntax-only`. A mismatching parameter or
return type is a hard "conflicting types" error. A negative control (changing `size_t bsize` to `int bsize`) was
confirmed to fail. For liboqs, `_Static_assert(offsetof(...) == N)` was written for every field of the mirrored
struct prefixes. The check files are not part of the repository; their text is reproduced at the end of section 7 so the
check can be repeated. Limitation: the C prototypes are the reviewer's translation of the Rust declarations
(`c_char` = `char`, `c_uint` = `unsigned int`, `c_int` = `int`, `usize` = `size_t`, `*mut u8` = `unsigned char *`);
the translation is mechanical on LP64 Linux, the only target exercised.

## 2. Hand-declared OpenSSL functions (`nokitty-openssl/src/ffi/mod.rs`)

| Declaration (Rust line) | Header evidence | Verdict | Action |
|---|---|---|---|
| `EVP_PKEY_CTX_new_from_pkey(libctx: *mut OSSL_LIB_CTX, pkey: *mut EVP_PKEY, propquery: *const c_char) -> *mut EVP_PKEY_CTX` (l.20) | H41 `evp.h:1652-1653`; H35 `evp.h:1860-1861`: `EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey, const char *propquery);`. `pkey` is non-const; return is a new owned context, NULL on failure. Ownership and lifetime: `doc/man3/EVP_PKEY_CTX_new.pod:41-45` says none of the arguments are duplicated and they "must remain unchanged for the lifetime of the returned EVP_PKEY_CTX". Call site (`Pkey::op_ctx`) passes `self.lib.ctx` and `self.ptr`, both held alive by `&self`, and the static `provider=default` query; the context is freed by `PkeyCtx::drop` through `EVP_PKEY_CTX_free` (`evp.h:1655`/`1863`). | matches | none |
| `OSSL_PARAM_construct_utf8_string(key: *const c_char, buf: *mut c_char, bsize: usize) -> OSSL_PARAM` (l.25) | H41/H35 `params.h:88-89`: `OSSL_PARAM OSSL_PARAM_construct_utf8_string(const char *key, char *buf, size_t bsize);`. Returns the struct by value; `struct ossl_param_st` is `core.h:85-91` in both trees (`key`, `data_type`, `data`, `data_size`, `return_size`). Passing `bsize == 0` makes the library call `strlen` (`doc/man3/OSSL_PARAM_int.pod:199-201`); the only call site passes the length of a non-empty internal digest name. The buffer is not copied: it must outlive the parameter array, which it does (`hkdf`). | matches | Added unit test `ossl_param_layout_matches_core_h` (size 40, offsets 0/8/16/24/32), because the by-value return depends on the `openssl_sys::OSSL_PARAM` layout |
| `RAND_bytes_ex(libctx: *mut OSSL_LIB_CTX, buf: *mut u8, num: usize, strength: c_uint) -> c_int` (l.30) | H41 `rand.h:74-75`; H35 `rand.h:77-78`: `int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength);`. Return 1 on success (checked `== 1`). | matches | none |
| `EVP_DigestSignInit_ex(ctx, pctx: *mut *mut EVP_PKEY_CTX, mdname: *const c_char, libctx, props: *const c_char, pkey: *mut EVP_PKEY, params: *const OSSL_PARAM) -> c_int` (l.36) | H41 `evp.h:781-784`; H35 `evp.h:861-864`: `__owur int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey, const OSSL_PARAM params[]);`. `mdname` NULL is allowed when the algorithm supports it (`doc/man3/EVP_DigestSignInit.pod:61`; used for ML-DSA). Ownership of `*pctx`: the context created inside the call "will be freed automatically when the EVP_MD_CTX is freed" and must not be freed by the caller (`EVP_DigestSignInit.pod:50-56`); `sign` never frees it and `MdCtx::drop` frees the owner. `__owur` is a warn-unused attribute and does not affect the ABI; the Rust code checks every return. | matches | none |
| `EVP_DigestVerifyInit_ex(...)` (l.45) | H41 `evp.h:793-796`; H35 `evp.h:872-875`, identical parameter list to the sign variant. Same pctx ownership rule. | matches | none |
| `OPENSSL_version_major/minor/patch() -> c_uint` (l.54-56) | H41 `crypto.h:180-182`; H35 `crypto.h:159-161`: `unsigned int OPENSSL_version_major(void);` etc. | matches | none |
| Constants `EVP_CTRL_AEAD_SET_IVLEN = 0x9`, `GET_TAG = 0x10`, `SET_TAG = 0x11` (l.60-62; hand-copied) | H41 `evp.h:293-295`; H35 `evp.h:387-389` (`#define EVP_CTRL_AEAD_SET_IVLEN 0x9`, `..._GET_TAG 0x10`, `..._SET_TAG 0x11`); `_Static_assert` passed on both. | matches | none |

Spot check of functions imported through `openssl-sys 0.9.118` and used in `unsafe` blocks (handwritten
`evp.rs`, `kdf.rs`, `types.rs`) against the same headers: `EVP_PKEY_encapsulate_init`/`encapsulate`/
`decapsulate_init`/`decapsulate` (H41 `evp.h:1828-1839`), `EVP_PKEY_fromdata` (`evp.h:1843-1844`, `param` is
non-const `OSSL_PARAM[]`), `EVP_PKEY_get_octet_string_param` (`evp.h:1861-1863`, `const EVP_PKEY *`),
`EVP_PKEY_CTX_set_params` (`evp.h:1660`, const params), `EVP_KDF_derive` (H41 `kdf.h:50-51`, H35 `kdf.h:44-45`),
`EVP_DigestFinalXOF` (H41 `evp.h:657`, H35 `evp.h:744`), `EVP_CIPHER_CTX_ctrl` (H41 `evp.h:840`). Parameter
types agree. This is a spot check, not a review of `openssl-sys`.

Notes that do not change a verdict:

* `octet_param` converts `*const u8` to `*mut c_void` with `cast_mut`. The header constructor takes `void *buf`.
  The buffers are only read by the operations used (import, context string, KDF inputs, and the test-only
  `kat-internal` parameters `ikme` and `test-entropy`), as the SAFETY comment
  states; this relies on provider behaviour for `EVP_PKEY_fromdata` (non-const `param`) and is unproven for
  third-party providers. Only the `default` provider is loaded.
* `EVP_PKEY_CTX_new_from_pkey` and the `*_Init_ex` calls take `*mut EVP_PKEY`; the key is never mutated by this
  crate after construction.

## 3. Hand-declared liboqs functions and struct mirror (`nokitty-oqs/src/ffi.rs`)

Common facts: `OQS_STATUS` is an enum `{OQS_ERROR = -1, OQS_SUCCESS = 0, OQS_EXTERNAL_LIB_ERROR_OPENSSL = 50}`
(`HQ common.h:171-178`), so it is `int`-sized (confirmed by `_Static_assert(sizeof(OQS_STATUS) == sizeof(int))`);
Rust `Status = c_int` and the comparison `== 0` is `OQS_SUCCESS`. `bool` in the structs is C `_Bool` (size 1,
confirmed) and Rust `bool` has the same representation. `OQS_API` is symbol visibility only
(`common.h:147-154`); the calling convention is the platform C convention, `extern "C"`.

| Declaration | Header evidence | Verdict | Action |
|---|---|---|---|
| `OQS_init()` | `common.h:218` `OQS_API void OQS_init(void);` | matches | none |
| `OQS_version() -> *const c_char` | `common.h:236` `OQS_API const char *OQS_version(void);` Static string, not freed by the caller. | matches | none |
| `OQS_KEM_new(name) -> *mut RawKem` | `kem.h:270`; NULL for an unknown or disabled algorithm (`kem.h:262-266` comment). Caller owns the object. | matches | none (NULL is checked) |
| `OQS_KEM_free(k)` | `kem.h:352`; "Frees an OQS_KEM object that was constructed by OQS_KEM_new". Implementation: `src/kem/kem.c:665-667` (`OQS_MEM_insecure_free`). The object holds no secret data (lengths and function pointers), so a non-zeroizing free is correct. | matches | none |
| `OQS_KEM_keypair(k: *const, pk, sk) -> Status` | `kem.h:299`; caller allocates `public_key`/`secret_key` from the `length_*` members (`kem.h:290` comment). `kem` const. | matches | none |
| `OQS_KEM_keypair_derand(k, pk, sk, seed: *const u8)` | `kem.h:285`; seed length is `length_keypair_seed` (`kem.h:185`); the Rust wrapper checks `seed.len()` first. | matches | none |
| `OQS_KEM_encaps(k, ct, ss, pk)` | `kem.h:330` argument order (ciphertext, shared_secret, public_key). | matches | none |
| `OQS_KEM_decaps(k, ss, ct, sk)` | `kem.h:345` argument order (shared_secret, ciphertext, secret_key). | matches | none |
| `OQS_SIG_new` / `OQS_SIG_free` | `sig.h:641`, `sig.h:726`. | matches | none |
| `OQS_SIG_keypair(s, pk, sk)` | `sig.h:655`. | matches | none |
| `OQS_SIG_sign_with_ctx_str(s, sig, sig_len: *mut usize, m, ml, ctx, cl, sk)` | `sig.h:691`: `(const OQS_SIG *sig, uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len, const uint8_t *ctx_str, size_t ctx_str_len, const uint8_t *secret_key)`. `signature_len` is output and may be smaller than `length_signature` (`sig.h:683`). `ctx_str` "can be set to NULL ... or if an empty context string is used" (`sig.h:686`). | matches (types); **defect in argument value, fixed** | An empty slice's `as_ptr()` is a dangling non-null pointer, not the documented NULL. Now passed as NULL through `opt_ptr` when the context is empty. Regression test `empty_interoperability_context_round_trips_through_null_pointer` |
| `OQS_SIG_verify_with_ctx_str(s, m, ml, sig, sl, ctx, cl, pk)` | `sig.h:719`: `(const OQS_SIG *sig, const uint8_t *message, size_t message_len, const uint8_t *signature, size_t signature_len, const uint8_t *ctx_str, size_t ctx_str_len, const uint8_t *public_key)`. Same NULL rule for `ctx_str` (`sig.h:714`). | matches (types); same argument fix | as above |

Struct prefix mirrors. `RawKem` mirrors `struct OQS_KEM` (`HQ kem.h:157-259`); `RawSig` mirrors `struct OQS_SIG`
(`sig.h:524-556`). Only the fields before the first function pointer are mirrored and the Rust code never
constructs, copies or frees these structs (it only reads through a `*mut` returned by the library, and frees it
with the library's own `*_free`).

| Field | Header line | C offset (LP64, verified by `_Static_assert(offsetof)`) | Rust field |
|---|---|---|---|
| `OQS_KEM.method_name` (`const char *`) | `kem.h:160` | 0 | `*const c_char` |
| `OQS_KEM.alg_version` | `kem.h:168` | 8 | `*const c_char` |
| `OQS_KEM.claimed_nist_level` (`uint8_t`) | `kem.h:171` | 16 | `u8` |
| `OQS_KEM.ind_cca` (`bool`) | `kem.h:174` | 17 | `bool` |
| `OQS_KEM.length_public_key` (`size_t`) | `kem.h:177` | 24 | `usize` |
| `length_secret_key` / `length_ciphertext` / `length_shared_secret` / `length_keypair_seed` / `length_encaps_seed` | `kem.h:179,181,183,185,187` | 32 / 40 / 48 / 56 / 64 | `usize` each |
| `OQS_SIG.method_name`, `alg_version` | `sig.h:527`, `sig.h:535` | 0, 8 | `*const c_char` |
| `OQS_SIG.claimed_nist_level` | `sig.h:538` | 16 | `u8` |
| `OQS_SIG.euf_cma`, `suf_cma`, `sig_with_ctx_support` (`bool`) | `sig.h:541`, `544`, `547` | 17, 18, 19 | `bool` |
| `OQS_SIG.length_public_key`, `length_secret_key`, `length_signature` | `sig.h:550`, `552`, `554` | 24, 32, 40 | `usize` |

Verdict: **matches**; field order, types and padding are identical for this header. Action: added unit tests
`raw_kem_prefix_matches_kem_h` and `raw_sig_prefix_matches_sig_h` (`offset_of!` assertions with the same numbers)
so a layout drift in the Rust mirror fails a test. These tests do not detect a different liboqs header; the
compile-time evidence for that is the C check at the end of section 7, to be rerun for any other liboqs version. The
mirror is only valid for liboqs 0.16.0 (and the accepted prefix); `OQS_version()` is parsed at initialization but
the mirror is not version-gated beyond that.

Function-pointer nullability: no function pointer inside `OQS_KEM`/`OQS_SIG` is read or called from Rust (all
calls go through the exported `OQS_*` entry points), so the question of which table entries may be NULL does not
arise on the Rust side. The entry points dispatch internally; `OQS_KEM_keypair_derand` and `OQS_KEM_encaps_derand`
exist in `HQ kem.h` and the Rust code calls only the former. Whether a particular algorithm leaves a table entry
NULL (for example `keypair_derand` for a KEM without derandomized support) is not stated in the header; for
the ML-KEM variants used here it is exercised by the `import_decapsulation_key_seed` tests.

Buffer-length contract: liboqs does not validate caller buffer sizes (the header only requires the caller to
allocate "sufficient memory", e.g. `kem.h:290`, `sig.h:648`). The wrappers allocate from the lengths
the library reports in the same object (`sizes()`), and check every caller-supplied input length with `need()`
before the call. `sign` requires `signature_len == length_signature` after the call, which holds for ML-DSA
(fixed-size) and would reject a variable-length scheme if one were ever enabled.

## 4. Ownership, lifetime, secret handling

### 4.1 `nokitty-openssl`

| Object | Allocation / free path | Review result |
|---|---|---|
| `OSSL_LIB_CTX` + `OSSL_PROVIDER` (`LibCtx`) | `OSSL_LIB_CTX_new`, `OSSL_PROVIDER_load`; `Drop`: `OSSL_PROVIDER_unload` then `OSSL_LIB_CTX_free` (H41 `crypto.h:649`, `provider.h:25,33`) | Defect fixed (section 5, D-1). Freed exactly once. `OSSL_LIB_CTX_new`/`_free` return convention: `doc/man3/OSSL_LIB_CTX.pod:135-139`. |
| `EVP_PKEY` (`Pkey`) | `EVP_PKEY_keygen` / `EVP_PKEY_fromdata`; `EVP_PKEY_free` in `Drop`; field order `ptr` then `lib` | Correct: `Drop::drop` frees the key first, then the `Arc<LibCtx>` field is released, so the context outlives the key. Output-pointer handling hardened (D-2). |
| `EVP_PKEY_CTX` (`PkeyCtx`) | `EVP_PKEY_CTX_new_from_name` / `_new_from_pkey`; `EVP_PKEY_CTX_free` | Correct on every return path (guard type). |
| `EVP_PKEY_CTX` returned through `pctx` of `*_Init_ex` | owned by the `EVP_MD_CTX` | Correct: never freed directly (documented rule, section 2). |
| `EVP_MD_CTX` (`MdCtx`) | `EVP_MD_CTX_new`; `EVP_MD_CTX_free` | Correct. `Digest` field order `ctx`, `_md`, `_lib`: context freed before the fetched `EVP_MD` and before the library context. |
| `EVP_MD` (`Md`), `EVP_CIPHER` (`Cipher`), `EVP_KDF` (`Kdf`) | `EVP_*_fetch`; `EVP_*_free` | Correct; locals declared fetched-object first, context second, so drop order frees the context first. |
| `EVP_CIPHER_CTX` (`CipherCtx`), `EVP_KDF_CTX` (`KdfCtx`) | `_new`; `_free` | Correct. OpenSSL clears key schedules when freeing these contexts (library behaviour, not verified here). |
| OpenSSL-allocated buffers | none are returned to Rust: every output goes into a caller `Vec`/array | `OPENSSL_free` is never required; there is no Rust-allocator/`OPENSSL_free` mixing. |

Secret copies and zeroization (`Secret<T>` zeroizes on drop and has a redacted `Debug`,
`nokitty-core/src/provider.rs:23-51`; `Vec<u8>::zeroize` clears the whole capacity):

| Site | Result |
|---|---|
| `Pkey::get_octets` (seed export) | Buffer zeroized on the post-call failure branch. Returned `Vec` is consumed by `to_array`, which zeroizes it on success and failure. |
| `Pkey::encapsulate` / `decapsulate` | Shared-secret `Vec` zeroized on every error return; on success moved into `to_array` (zeroized) then `Secret`. |
| `gcm_open` | Plaintext buffer zeroized on every failure path after the buffer exists, including tag failure (GCM releases plaintext before the tag check). Earlier failures (`update_aad`, tag set) occur before the buffer is allocated. |
| `gcm_seal` | Output is ciphertext, not secret. |
| `hkdf` | Output buffer zeroized on failure; the input key material is borrowed, never copied. |
| `generate_key` (AES) | The stack key was already zeroized after wrapping; the **RNG-failure path left it unzeroized** (D-3, fixed). |
| `import_key`, `Secret::new(*key.expose_secret())` | Copy of a 32-byte array into the new `Secret`; the by-value move may leave a stack copy that is not zeroized. Inherent to moving a `[u8; N]` into a constructor in safe Rust; not fixed, recorded as a residual risk (R-1). |
| Debug/Display | `LibCtx` prints `LibCtx(..)`; `OsslKey` prints algorithm and kind only (`finish_non_exhaustive`); `Secret` is redacted; `OpenSslProvider` derives `Debug` over redacted members. New test `debug_output_never_contains_secret_bytes`. No logging exists in either crate. Error values carry static strings; the OpenSSL error queue is cleared and never surfaced (`ffi/mod.rs` header comment). |

### 4.2 `nokitty-oqs`

| Object | Allocation / free path | Review result |
|---|---|---|
| `OQS_KEM`, `OQS_SIG` (`Kem`, `Sig`) | `OQS_*_new`; `OQS_*_free` in `Drop`, once | Correct. Objects are created per operation (`kem_for`, `sig_for`) and dropped at the end of the call, including on error returns. No object holds secrets. |
| Secret keys | `OqsKey.secret: Secret<Vec<u8>>` zeroized on drop | Correct. Secret `Vec`s are zeroized on every error return of `keypair`, `keypair_from_seed`, `encaps`, `decaps`. The ML-KEM seed kept for a seed-imported key is a `Secret`. |
| Allocator mixing | liboqs allocates only the `OQS_KEM`/`OQS_SIG` structs, freed by liboqs | No cross-allocator frees. |
| liboqs-internal copies | liboqs stack and heap temporaries are outside this crate's control (this build does not use liboqs' OpenSSL integration, `oqsconfig.h:37-40`) | Residual risk R-2; this provider is research-only. |
| Debug | `Kem(..)`, `Sig(..)`; `OqsKey` has no `Debug`; new test `debug_output_never_contains_secret_bytes` | No exposure. |

## 5. Defects found and fixed, regression tests

| ID | Crate | Defect | Fix | Test |
|---|---|---|---|---|
| D-1 | openssl | `LibCtx::new` evaluated `cstr("default")?` after `OSSL_LIB_CTX_new`; a failure there returns without freeing the library context (latent leak; unreachable for the constant name, but a leak path in code that must have none). | The provider name is now the C-string literal `c"default"`; no fallible step remains between creation and the paired free. | Not reachable by input. `lib_ctx_create_drop_cycles` (64 create/drop cycles) and `failure_paths_do_not_leak` pass under Valgrind with no definite leak. |
| D-2 | openssl | `Pkey::generate` and `Pkey::from_params` tested `r <= 0 \|\| pk.is_null()` and returned without freeing a non-null output pointer, which would leak if a library version ever returns failure with a non-NULL key. | A non-null output is wrapped in `Pkey` first (`Pkey::adopt`), so any failure return drops it. | Defence in depth; the current library does not exercise it. `failure_paths_do_not_leak` covers the failing calls under Valgrind. |
| D-3 | openssl | `generate_key` returned early on an RNG failure with a partially filled 32-byte stack key not zeroized. | Zeroize the buffer on that path. | Not reachable without a failing DRBG; covered by review and the existing generate tests. |
| D-4 | oqs | An empty context was passed to `OQS_SIG_sign_with_ctx_str` / `OQS_SIG_verify_with_ctx_str` as Rust's dangling non-null pointer, not the NULL the header documents for "no context". | `opt_ptr` passes NULL when the slice is empty. | `empty_interoperability_context_round_trips_through_null_pointer` (liboqs 0.16.0: sign/verify with an empty context round-trips for all three ML-DSA sets, with empty and non-empty messages; a mismatched context is rejected); `opt_ptr_is_null_exactly_for_empty`. |

New tests that exercise the review claims (no defect): `concurrent_sign_encapsulate_decapsulate_on_shared_keys`,
`keys_outlive_the_provider`, `key_outlives_every_other_context_handle`, `debug_output_never_contains_secret_bytes`
(both crates), `concurrent_use_of_shared_liboqs_keys`, the layout tests above.

Residual risks (not fixed):

* R-1: moving a `[u8; N]` secret by value into `Secret::new` can leave an un-zeroized copy on the stack.
* R-2: liboqs and OpenSSL internal temporaries are not controlled by this code.
* R-3: liboqs RNG failure calls `exit()` (`liboqs src/common/rand/rand.c:72,78,92`); known finding F2, documented in the crate header.

## 6. Thread safety of `unsafe impl Send/Sync`

| Type | Claim | Citation found | Status |
|---|---|---|---|
| `LibCtx` (`Send + Sync`) | an `OSSL_LIB_CTX` may be used from several threads | `doc/man7/ossl-guide-libraries-introduction.pod:126-127` (4.1.1 tree) and the same lines in the 3.5 tree: "it is always safe to use an OSSL_LIB_CTX in multiple threads". The crate also never mutates the context after construction. | Supported by documentation. |
| `Pkey` (`Send + Sync`) | an `EVP_PKEY` used only through non-mutating operations may be shared | `doc/man7/openssl-threads.pod` (lines 40-56 in the 4.1.1 tree): objects are thread-safe "as long as the API's being invoked don't modify the object", and cached state updated under locks is allowed; separate `EVP_PKEY_CTX` objects may be used concurrently. This is a general rule: **no page names `EVP_PKEY` as shareable**, and the page warns that `const` does not mean immutable. | **Partially supported / unproven for `EVP_PKEY` specifically.** Evidence is empirical: `concurrent_use_of_shared_keys` (8 threads x 50 verifications) and the new `concurrent_sign_encapsulate_decapsulate_on_shared_keys` (8 threads, shared private and public keys, signing, encapsulation, decapsulation) pass on 3.5.10 and 4.1.1. No ThreadSanitizer run was performed. |
| `Digest` (`Send` only) | moved between threads, never shared | `Digest` is mutated through `&mut self` or consumed; no sharing. | Justified by construction. |
| `Kem`, `Sig` (`Send + Sync`) | immutable function tables | **No header or documentation statement.** liboqs `HQ` has only the `OQS_thread_stop` note (`common.h:221-225`, relevant only to builds using liboqs' OpenSSL integration, which this build does not). Implementation read: `OQS_KEM_new` builds the object with `OQS_MEM_calloc` and fills lengths and static function pointers (`src/kem/ml_kem/kem_ml_kem_768.c:11`); `OQS_KEM_free` is `free` (`src/kem/kem.c:665-667`); CPU-extension detection is guarded by `pthread_once` (`src/common/common.c:38,222`); `OQS_init` is a thin wrapper (`common.c:237`). | **Unproven by documentation; supported by source reading for version 0.16.0 only.** In practice neither type is shared: both are created and dropped inside one call. Exercised by `concurrent_use_of_shared_liboqs_keys` (6 threads, per-call `OQS_KEM`/`OQS_SIG`). The liboqs RNG hook (`oqs_randombytes_algorithm`) is a process-global function pointer that this crate never changes. |

The three `unsafe impl Send/Sync` on `Kem`/`Sig` could be removed without effect on the public API: neither type
leaves the module and `OqsKey` stores only `Vec`s. The change was not made because it is not a defect; it is
recorded as an option for the architecture owner.

## 7. Verification evidence

Commands and results are recorded in the review report that accompanied this change and, for the repository, in
`ACCEPTANCE.md` only when the owner of that file records them. Summary of what was executed for this document:

* C prototype and layout compile checks (end of this section): exit 0 on both OpenSSL header trees and on the liboqs
  headers; both negative controls fail as expected.
* `bash scripts/provider-verify.sh` with OpenSSL 4.1.1 and with 3.5.10: exit 0.
* Valgrind (`--error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite`) over every test binary of
  both crates, against both OpenSSL versions: exit 0, 0 errors, 0 bytes definitely lost.

### Check files used for the compiler evidence

OpenSSL (compile with `gcc -std=c11 -Wall -Werror -fsyntax-only -I<prefix>/include`):

```c
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/params.h>
#include <openssl/crypto.h>
#include <openssl/core.h>
#include <stddef.h>
EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey, const char *propquery);
OSSL_PARAM OSSL_PARAM_construct_utf8_string(const char *key, char *buf, size_t bsize);
int RAND_bytes_ex(OSSL_LIB_CTX *libctx, unsigned char *buf, size_t num, unsigned int strength);
int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey, const OSSL_PARAM *params);
int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey, const OSSL_PARAM *params);
unsigned int OPENSSL_version_major(void);
unsigned int OPENSSL_version_minor(void);
unsigned int OPENSSL_version_patch(void);
_Static_assert(EVP_CTRL_AEAD_SET_IVLEN == 0x9 && EVP_CTRL_AEAD_GET_TAG == 0x10 && EVP_CTRL_AEAD_SET_TAG == 0x11, "ctrl codes");
_Static_assert(sizeof(OSSL_PARAM) == 40 && offsetof(OSSL_PARAM, key) == 0 && offsetof(OSSL_PARAM, data_type) == 8
    && offsetof(OSSL_PARAM, data) == 16 && offsetof(OSSL_PARAM, data_size) == 24 && offsetof(OSSL_PARAM, return_size) == 32, "OSSL_PARAM");
int main(void) { return 0; }
```

liboqs (compile with `-I<prefix>/include`): `#include <oqs/oqs.h>`, then
`_Static_assert(offsetof(OQS_KEM, F) == N, ...)` for the ten `OQS_KEM` fields and nine `OQS_SIG` fields with the
offsets in section 3, `_Static_assert(sizeof(bool) == 1)`, `_Static_assert(sizeof(OQS_STATUS) == sizeof(int))`,
and re-declarations of the eleven `OQS_*` functions with the prototypes given in `kem.h`/`sig.h`/`common.h`.

## 8. Open coordination items for the architecture owner

* O-1: decide whether `Pkey: Sync` should stay on the strength of the general `openssl-threads(7)` rule plus
  tests, or whether shared use should be limited to documented patterns (for example one `EVP_PKEY` per thread via
  `EVP_PKEY_up_ref`). No algorithm or format change is implied.
* O-2: decide whether to drop `unsafe impl Send/Sync` on `Kem`/`Sig` (section 6) since nothing needs them.
* O-3: the `RawKem`/`RawSig` mirrors are valid for liboqs 0.16.0 only; if other liboqs versions are accepted,
  the mirror needs a version gate or a generated-bindings step. Not decided here.

## Independent review by Agent 03 (2026-12-04, O-14)

Non-author review of the hand-declared OpenSSL externs in `crates/nokitty-openssl/src/ffi/mod.rs` against
the installed OpenSSL 3.5.10 headers (`include/openssl/*.h`), extracted with `grep` at review time.

| Extern | Header prototype | Rust declaration | Result |
|---|---|---|---|
| `EVP_PKEY_CTX_new_from_pkey` | `(OSSL_LIB_CTX *, EVP_PKEY *, const char *) -> EVP_PKEY_CTX *` | `(*mut OSSL_LIB_CTX, *mut EVP_PKEY, *const c_char) -> *mut EVP_PKEY_CTX` | Match |
| `OSSL_PARAM_construct_utf8_string` | `(const char *, char *, size_t) -> OSSL_PARAM` (by value) | `(*const c_char, *mut c_char, usize) -> OSSL_PARAM` | Match; `openssl-sys` 0.9.118 `OSSL_PARAM` is `#[repr(C)]` with the five fields of `struct ossl_param_st` in order |
| `RAND_bytes_ex` | `(OSSL_LIB_CTX *, unsigned char *, size_t, unsigned int) -> int` | `(*mut OSSL_LIB_CTX, *mut u8, usize, c_uint) -> c_int` | Match; only `r == 1` is success |
| `EVP_DigestSignInit_ex` | `(EVP_MD_CTX *, EVP_PKEY_CTX **, const char *, OSSL_LIB_CTX *, const char *, EVP_PKEY *, const OSSL_PARAM[]) -> int`, `__owur` | same order and mutability | Match; `<= 0` is an error |
| `EVP_DigestVerifyInit_ex` | as above | same | Match; `<= 0` is an error |
| `OPENSSL_version_major/minor/patch` | `(void) -> unsigned int` | `() -> c_uint` | Match |

`EVP_DigestVerify` is accepted only on exactly `1`; `0` is a clean `false` with the error queue cleared, and
any other value is `InternalProviderFailure`, so a negative return can never be read as success.
`Send`/`Sync` for `LibCtx` and `Pkey` rest on OpenSSL's documented thread safety for a library context and
for read-only use of a constructed `EVP_PKEY` (a fresh `EVP_PKEY_CTX` per operation); `Digest` is `Send`
only. Verdict: no defect found. The reviewer did not author this code; this is not an independent
third-party security review.

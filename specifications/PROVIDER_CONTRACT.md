# NoKitty Cryptographic Provider Contract

| Field | Value |
|---|---|
| Document | `specifications/PROVIDER_CONTRACT.md` |
| Contract version | 0.1 (`CONTRACT_VERSION { major: 0, minor: 1 }`) |
| Status | PROPOSED by Agent 03 (ADR-0101, ADR-0103: accepted by the owner 2026-12-04; this document itself is not separately accepted) |
| Normative Rust text | `reference-models/nokitty-refmodel/src/contract.rs` (compiler-checked) |
| Implementer | Agent 02 (`nokitty-openssl`, `nokitty-oqs`) |

## 1. Purpose and boundary

A provider is the only component that executes cryptographic primitives. NoKitty owns three things:

- authorization, through the policy engine;
- encodings (DER, PEM, the canonical KDF `info`);
- lifecycle bookkeeping, including AEAD invocation budgets.

A provider owns key material, primitive execution and randomness. The boundary rules:

- Providers receive and return only **FIPS-defined raw encodings**: the ML-KEM `ek`, `ct` and 64-byte
  seed; the ML-DSA `pk`, `sig` and 32-byte seed; raw AES keys. No SPKI, PKCS#8 or PEM crosses this
  boundary. This isolates provider-specific formats (§7.4) and keeps parsers out of native code.
- Every operation method takes a `&Grant` issued by the policy engine. It MUST check
  `grant.covers(own_id, algorithm, operation)` before doing anything else (`check_grant`).
- A provider never chooses an algorithm, parameter set, nonce policy or fallback. It does exactly what
  it was asked, or it fails.

## 2. Provider classes

| Class | May serve | v0.1 members |
|---|---|---|
| `Operational` | Operational-mode policies | `openssl` |
| `Research` | Research-mode policies only | `liboqs` (feature `research-oqs`, never default) |

Classes are reported by the provider and checked twice. Policy validation refuses a provider whose
class does not match the policy mode. Evaluation also checks the class at runtime
(`DenyReason::ProviderClassMismatch`, test `nk_inv_004_research_cannot_enter_operational`).

## 3. Approved providers (v0.1)

### 3.1 OpenSSL (Operational)

| Item | Requirement | Evidence (verified 2026-12-04) |
|---|---|---|
| First line with ML-KEM, ML-DSA and SLH-DSA in the default provider | 3.5.0 (8 Apr 2025) | `openssl/openssl` branch `openssl-3.5`, `CHANGES.md` |
| Accepted runtime versions | `[3.5.0, 3.6.0)` ∪ `[4.0.0, 4.2.0)` | 3.5 is the LTS line (EOL 2030-04-08, per the endoflife.date data file; the official page was unreachable). 4.0.x and 4.1.x are current. 3.6 reached EOL on 2026-11-01 and is **rejected**. 3.0.x lacks PQC and is **rejected**. Any line not listed here is rejected until it is evaluated (fail closed). |
| Release builds | Latest patch of an accepted line at release time (3.5.10 / 4.0.4 / 4.1.1 on 2026-12-04) | `github.com/openssl/openssl/releases` |
| License | Apache-2.0 (since 3.0.0) | `LICENSE.txt`; `CHANGES.md` "Changes between 1.1.1 and 3.0.0" |
| ML-KEM implementation lineage | Ported from BoringSSL (C++ to C) | 3.5 `CHANGES.md` |
| ML-DSA implementation lineage | Derived from BoringSSL C++ | 3.5 `CHANGES.md` |
| Prehash ML-DSA and SLH-DSA | Not supported | `doc/man7/EVP_SIGNATURE-ML-DSA.pod`, `EVP_SIGNATURE-SLH-DSA.pod` |
| ML-KEM implicit rejection | Implemented (Kbar computed unconditionally) | `crypto/ml_kem/ml_kem.c` |
| Known PQC-adjacent CVEs | CVE-2025-15469 (`openssl dgst` truncation at 16 MiB with one-shot signers; app only; fixed in 3.5.5). CVE-2026-2673 (TLS group selection; fixed in 3.5.6). Neither affects the library APIs NoKitty uses. | 3.5 `CHANGES.md` |
| FIPS 140-3 | CMVP #5586 is **reported** for the OpenSSL FIPS Provider 3.5.9. Its scope is UNVERIFIED (the CMVP page was unreachable). | Third-party report only. **NoKitty makes no FIPS claim** (`SECURITY_CLAIMS.md`). |

### 3.2 liboqs (Research)

| Item | Requirement / finding |
|---|---|
| Version | 0.16.0 (2026-07-09) or newer stable. Release candidates are rejected. |
| Upstream position | "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA." (liboqs `README.md`). **This is why liboqs can only ever be `Research`.** |
| Use in NoKitty | Cross-implementation interoperability and KAT comparison (`VERIFICATION_STRATEGY.md` Level 4), and the research laboratory. Never linked into default builds. |
| ML-KEM lineage | `pq-code-package/mlkem-native`, a fork of the pq-crystals reference implementation |
| ML-DSA lineage | `pq-code-package/mldsa-native` (the default since 0.16.0), a fork of the pq-crystals reference implementation |
| Rust binding | `oqs` 0.11.0 bundles liboqs 0.13.0 and has not been published for about 19 months. **NoKitty MUST NOT use the bundled liboqs.** Link a separately built liboqs ≥ 0.16.0 (feature `oqs-sys/non-portable` is not required), or write a minimal owned FFI layer under `FFI_SECURITY.md`. |
| Relevant advisories | CVE-2024-36405 (Clang-induced secret-dependent branch in `poly_frommsg`, fixed in 0.10.1); HQC issues (CVE-2024-54137, CVE-2025-48946, CVE-2025-52473); an SLH-DSA verification out-of-bounds read (GHSA-4v62-6gqr-8xw7, fixed in 0.17.0). **HQC and all non-FIPS algorithms are excluded even in research builds unless a research charter entry names them.** |

### 3.3 Independence statement

OpenSSL ML-KEM/ML-DSA (BoringSSL lineage) and liboqs ML-KEM/ML-DSA (pq-crystals lineage, by way of
mlkem-native and mldsa-native) are **separate code bases**. Agreement between them on NIST ACVP vectors
and on cross-encapsulation is meaningful evidence of interoperability. It is **not** independence of
assumptions: both implement the same FIPS algorithms over the same MLWE/MSIS assumptions. aws-lc and
aws-lc-rs share code lineage with liboqs (both use mlkem-native and mldsa-native), so they add no code
diversity relative to liboqs. The source for these statements is the upstream READMEs and `CHANGES.md`
cited in §3.1 and §3.2.

## 4. Lifecycle

```
             initialize(config)
 [Unloaded] ─────────────────────► [Initializing] ──self-tests pass──► [Ready] ──drop──► [Released]
                                        │                                │
                                        └─fatal error──► [Failed]        └─ (no transition back to Initializing)
```

1. **Initialize.** Steps, in order:
   1. Create a provider-private library context. For OpenSSL that is `OSSL_LIB_CTX_new()`, never the
      global default context.
   2. Load only the intended provider into it: OpenSSL `default`, or `fips` when a FIPS profile is
      configured.
   3. Every algorithm fetch MUST use the property query `provider=default` (or `fips=yes`). This stops a
      third-party provider registered through `openssl.cnf`, such as `oqsprovider`, from silently
      substituting an implementation [NK-INV-017].
   4. Read the **runtime** library version (`OpenSSL_version_num()`), not the compile-time header
      version.
   5. Refuse to initialize if the contract major version differs (`ProviderInitialization`).
2. **Discover capabilities.** For every `(algorithm, operation)` pair that the provider implements and
   the registry classifies as anything other than `DISABLED`/`UNKNOWN`, run a self-test at
   initialization. Report the pair only if its self-test passes:
   - Hashes: the FIPS 180-4 / FIPS 202 "abc" example digests.
   - ML-KEM: a seeded KeyGen KAT, then an encaps/decaps round trip with equal shared secrets, then a
     tampered-ciphertext decaps that returns a *different* secret (implicit rejection).
   - ML-DSA: a seeded KeyGen KAT, then sign/verify, then a tampered-message verify that MUST fail.
   - AES-GCM: an SP 800-38D example-vector KAT, then a tamper test that MUST return
     `AuthenticationFailed`.
   - HKDF: RFC 5869 Appendix A test case 1 (SHA-256).

   KAT inputs come from `VERIFICATION_STRATEGY.md` §4 sources only. If **no** capability passes, return
   `ProviderInitialization`.
3. **Validate configuration.** The facade evaluates the policy against the provider descriptor
   (id, runtime version, class, capabilities) before the first operation.
4. **Execute.** Each operation is an independent call with its own `EVP_PKEY_CTX` or `EVP_CIPHER_CTX`.
   Contexts are never cached across calls or shared across threads.
5. **Handle failures.** See §6. A provider never retries on another provider, and never with other
   parameters.
6. **Release.** `Drop` frees native objects. Secret-bearing native objects are freed through the
   provider's free function (`EVP_PKEY_free` / `EVP_CIPHER_CTX_free`). That these functions clear ML-KEM
   and ML-DSA key material is **expected but not yet confirmed** (coordination item C-5). `SECRET_HANDLING.md` §6 states the limits.

## 5. Rust interface (normative)

The compiler-checked text is `reference-models/nokitty-refmodel/src/contract.rs`. It is reproduced
here in condensed form; if the two differ, the `.rs` file wins.

```rust
pub trait Provider: Send + Sync + 'static {
    fn identity(&self) -> &ProviderIdentity;            // id, implementation, runtime version, contract version, class, build_info
    fn capabilities(&self) -> &[(Algorithm, Operation)]; // self-tested at initialize
    fn kem(&self) -> Option<&dyn KemOps> { None }
    fn signature(&self) -> Option<&dyn SignatureOps> { None }
    fn aead(&self) -> Option<&dyn AeadOps> { None }
    fn digest(&self) -> Option<&dyn DigestOps> { None }
    fn kdf(&self) -> Option<&dyn KdfOps> { None }
}

pub trait KeyHandle: Send + Sync + 'static {
    fn algorithm(&self) -> Algorithm;   // bound at creation; immutable
    fn provider(&self) -> ProviderId;   // providers MUST reject foreign handles (ProviderMismatch)
    fn kind(&self) -> KeyKind;          // Public | Private | Symmetric
    fn as_any(&self) -> &dyn Any;       // owning provider's downcast only
}

pub trait KemOps: Send + Sync {
    fn generate(&self, g: &Grant, alg: Algorithm) -> Result<KeyPair, Error>;
    fn import_encapsulation_key(&self, g: &Grant, alg: Algorithm, ek: &[u8]) -> Result<Box<dyn KeyHandle>, Error>;
    fn import_decapsulation_key_seed(&self, g: &Grant, alg: Algorithm, seed: &MlKemSeed) -> Result<Box<dyn KeyHandle>, Error>;
    fn export_encapsulation_key(&self, g: &Grant, key: &dyn KeyHandle) -> Result<Vec<u8>, Error>;
    fn export_decapsulation_key_seed(&self, g: &Grant, key: &dyn KeyHandle) -> Result<MlKemSeed, Error>;
    fn encapsulate(&self, g: &Grant, ek: &dyn KeyHandle) -> Result<(Vec<u8>, SharedSecret), Error>;
    fn decapsulate(&self, g: &Grant, dk: &dyn KeyHandle, ct: &[u8]) -> Result<SharedSecret, Error>;
}

pub trait SignatureOps: Send + Sync {
    fn generate(&self, g: &Grant, alg: Algorithm) -> Result<KeyPair, Error>;
    fn import_verification_key(&self, g: &Grant, alg: Algorithm, pk: &[u8]) -> Result<Box<dyn KeyHandle>, Error>;
    fn import_signing_key_seed(&self, g: &Grant, alg: Algorithm, seed: &MlDsaSeed) -> Result<Box<dyn KeyHandle>, Error>;
    fn export_verification_key(&self, g: &Grant, key: &dyn KeyHandle) -> Result<Vec<u8>, Error>;
    fn export_signing_key_seed(&self, g: &Grant, key: &dyn KeyHandle) -> Result<MlDsaSeed, Error>;
    fn sign(&self, g: &Grant, sk: &dyn KeyHandle, msg: &[u8], ctx: &SignatureContext) -> Result<Vec<u8>, Error>;
    fn verify(&self, g: &Grant, pk: &dyn KeyHandle, msg: &[u8], ctx: &SignatureContext, sig: &[u8]) -> Result<(), Error>;
}

pub trait AeadOps: Send + Sync {
    fn generate_key(&self, g: &Grant, alg: Algorithm) -> Result<Box<dyn KeyHandle>, Error>;
    fn import_key(&self, g: &Grant, alg: Algorithm, key: &Aes256Key) -> Result<Box<dyn KeyHandle>, Error>;
    fn seal(&self, g: &Grant, key: &dyn KeyHandle, aad: &[u8], pt: &[u8]) -> Result<Sealed, Error>;
    fn open(&self, g: &Grant, key: &dyn KeyHandle, nonce: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8; 16]) -> Result<SecretVec, Error>;
}

pub trait DigestOps: Send + Sync { fn hasher(&self, g: &Grant, alg: Algorithm) -> Result<Box<dyn Hasher>, Error>; }
pub trait Hasher: Send { fn update(&mut self, d: &[u8]) -> Result<(), Error>; fn finish(self: Box<Self>, out_len: usize) -> Result<Vec<u8>, Error>; }
pub trait KdfOps: Send + Sync {
    fn hkdf(&self, g: &Grant, alg: Algorithm, ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Result<SecretVec, Error>;
}
```

### 5.1 Design resolutions

| Question | Resolution | Reason |
|---|---|---|
| Static or dynamic dispatch | `Arc<dyn Provider>` with `&dyn` operation traits | A provider is replaced at runtime, from configuration (implementation agility). Generic associated types would make the provider part of every type signature and leak provider identity into the public API. |
| Key object ownership | `Box<dyn KeyHandle>`, owned by the facade's typed wrappers. Native key memory is owned by the provider object inside the handle. | Keys never leave their provider in decoded form. The facade cannot inspect secret key material. |
| Handle from another provider | `ProviderMismatch`; no conversion | No silent re-import (NK-INV-017). Moving a key between providers is an explicit migration (`MIGRATION_ENGINE.md`). |
| Lifetimes | Methods borrow inputs (`&[u8]`) and return owned outputs. No borrowed outputs. | Removes lifetime coupling to native buffers. |
| Thread safety | `Provider`, every `*Ops` trait and `KeyHandle` are `Send + Sync`. `Hasher` is `Send` only. | OpenSSL 3 `EVP_PKEY` objects may be shared read-only across threads after creation. Per-operation contexts are created per call. |
| Secret-bearing outputs | `Secret<T>` (zeroizing, not `Clone`, redacted `Debug`) | `SECRET_HANDLING.md` |
| Capability reporting | A static slice computed once at initialization through self-tests | Deterministic policy inputs (NK-ARCH-004). Capabilities never change after initialization. |
| Provider-independent metadata | `Algorithm`, `KeyKind`, `ProviderId`, runtime `Version` | That is all the policy engine needs. |
| Randomness abstraction | None in the trait | Every random value is drawn inside the provider, from its own DRBG, during the operation that needs it (`RANDOMNESS.md` §3). |
| Grant | Issued only by `nokitty-core::policy`. It is not `Clone` and has no public constructor (compile-fail doctests). | NK-INV-002. Because the grant type and the policy engine live in the same crate, the restriction holds across crate boundaries. |

## 6. Error normalization

1. Providers return only `nokitty_core::Error`, whose kinds are listed in `ERROR_CONTRACT.md`.
2. OpenSSL error-queue contents (library, reason, file, line and data strings) MUST NOT enter public
   errors. After every call that can fail, the provider drains the queue (`ERR_clear_error`) so that
   errors cannot leak between operations. With the `diagnostics` feature off, nothing is kept. With it
   on, only numeric `(lib, reason)` pairs may be kept, inside `Error`'s internal diagnostic field.
3. Mapping table, which is mandatory:

   | Native condition | ErrorKind |
   |---|---|
   | Fetch returned NULL for an algorithm the registry knows | `UnsupportedAlgorithm` |
   | Wrong input length detected before the native call | `InvalidInputLength` |
   | Key import rejected (length, modulus check, hash check) | `InvalidKey` |
   | `EVP_DigestVerify` returned 0 | `InvalidSignature` |
   | `EVP_DigestVerify` returned negative, or any other verify error | `InvalidSignature` (the facade also maps it so; never success) |
   | `EVP_DecryptFinal_ex` ≤ 0 under GCM | `AuthenticationFailed` |
   | `RAND_bytes` / DRBG failure | `RandomnessFailure` |
   | Allocation failure | `ResourceLimitExceeded` |
   | Anything else | `InternalProviderFailure` |

4. Decapsulation of a ciphertext with the correct length MUST NOT produce an error that depends on
   ciphertext validity. Implicit rejection returns a pseudorandom secret (`KEY_ESTABLISHMENT.md` §5).

## 7. Security constraints

1. **Explicit identifiers.** Each method receives an `Algorithm`, or a handle bound to one. There are no
   string algorithm names at this boundary.
2. **No implicit fallback.** On failure the provider returns an error. The facade never re-dispatches
   (test `nk_inv_003_provider_failure_is_not_retried_elsewhere`).
3. **Restricted private-key export.**
   - ML-KEM exports only the 64-byte seed.
   - ML-DSA exports only the 32-byte seed.
   - If the provider did not retain the seed, export returns `UnsupportedOperation`. It MUST NOT fall back
     to the expanded key. For OpenSSL this means setting `ml-kem.retain_seed` / `ml-dsa.retain_seed` to
     true, which is their documented default. Verify it.
   - AES keys are not exportable in v0.1. `ExportPrivateKey` is not an applicable operation for the AEAD
     family (`Operation::applies_to`), so no policy can authorize it.
4. **Provider-specific formats isolated.**
   - Expanded ML-KEM `dk` and ML-DSA `sk` encodings, and the OpenSSL formats `seed-priv`, `priv-only`,
     `oqskeypair`, `bare-seed` and `bare-priv`, never leave `nokitty-openssl`.
   - Import accepts the seed only. On OpenSSL import, set `ml-kem.input_formats` / `ml-dsa.input_formats`
     to the seed form so that no other format is accepted.
5. **Input size constraints** apply before the native call (`RESOURCE_LIMITS.md`).
6. **Thread safety** as in §5.1. There is no global mutable state in providers apart from the
   library context, which is created once and read-only afterwards.

## 8. Selection, replacement and compromise

1. **Selection.**
   - The `Context` binds each algorithm to the first provider, in *policy order*, that the policy
     authorizes.
   - Capability is not consulted at binding time. An authorized but incapable provider produces
     `UnsupportedAlgorithm`. It never shifts the work to the next provider (test
     `nk_inv_003_incapable_bound_provider_is_an_error_not_a_fallback`).
2. **Replacement** means a new `Context` with a new policy version. That is implementation agility
   (`CRYPTO_AGILITY.md` §2.1). Keys held as handles from the old provider are not usable with the new
   one; seeds are re-imported explicitly.
3. **Version rejection.** The runtime version must fall in an accepted range (§3.1). Otherwise the
   result is `ProviderVersionRejected` (test
   `nk_inv_017_provider_identity_version_and_authorization_are_distinct`).
4. **Provider compromise.** A malicious or buggy provider defeats every confidentiality, integrity and
   authenticity property for the operations it performs. NoKitty's architecture cannot defend against
   that (`THREAT_MODEL.md` §8). What NoKitty does guarantee:
   - a compromised *research* provider cannot affect operational policy;
   - replacing a provider is an explicit, versioned change;
   - the provider identity of each operation is recorded;
   - cross-provider KATs (Level 4) detect gross functional divergence. They do not detect a provider that
     is malicious only on chosen inputs.

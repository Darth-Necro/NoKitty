# Provider Compatibility Matrix, Registry Evidence, and Proposed Contract

All results: `research/provider-probes`, OpenSSL 4.1.1 (and 3.5.10 where noted), liboqs 0.16.0 `STD`, Linux x86-64. "Not executed" means exactly that; nothing is inferred.
Legend — **KAT**: matches independent vector. **SELF**: round-trip by the same provider only. **IOP**: cross-provider. **NEG**: tamper/malformed behaviour. **—**: provider does not offer / not applicable. **NE**: not executed.

## 1. Algorithm × provider matrix

| Candidate (exact identifier) | Standard | OpenSSL 4.1.1 / 3.5.10 | liboqs 0.16.0 | Verification performed |
|---|---|---|---|---|
| `ML-KEM-512` | FIPS 203 | ✔ / ✔ | ✔ (`ML-KEM-512`) | SELF×2, KAT keygen+encap+decap×2 providers, IOP×4, NEG |
| `ML-KEM-768` | FIPS 203 | ✔ / ✔ | ✔ | same |
| `ML-KEM-1024` | FIPS 203 | ✔ / ✔ | ✔ | same |
| `ML-DSA-44` | FIPS 204 | ✔ / ✔ | ✔ | SELF×2, KAT keygen+siggen (OpenSSL), KAT sig verify (liboqs), IOP×3 (+ctx), NEG |
| `ML-DSA-65` | FIPS 204 | ✔ / ✔ | ✔ | same |
| `ML-DSA-87` | FIPS 204 | ✔ / ✔ | ✔ | same |
| `SLH-DSA-SHA2-128f`, `-SHAKE-128f` | FIPS 205 | ✔ / ✔ | ✔ (`SLH_DSA_PURE_*_128F`) | SELF×2, KAT keygen (OpenSSL), IOP×3 (+ctx), NEG |
| `SLH-DSA-SHA2-128s`, `-SHAKE-128s` | FIPS 205 | ✔ / ✔ | ✔ | KAT keygen (OpenSSL); timing; SELF/IOP **NE** |
| `SLH-DSA-{SHA2,SHAKE}-{192,256}{s,f}` (8 sets) | FIPS 205 | ✔ / ✔ | ✔ | KAT keygen (OpenSSL) only; everything else **NE** |
| `AES-256-GCM` | SP 800-38D | ✔ / ✔ (`aes-256-gcm`) | — | KAT (GCM spec TC16, AAD), NEG×10, tag-truncation observation |
| `SHA-256/384/512` | FIPS 180-4 | ✔ | — | KAT ("abc") |
| `SHA3-256`, `SHA3-512` | FIPS 202 | ✔ | — | KAT (empty input) |
| `SHAKE128`, `SHAKE256` | FIPS 202 | ✔ (needs `EVP_DigestFinalXOF`, not in `openssl` safe crate) | — | KAT + prefix property |
| `HKDF` (SHA-256) | RFC 5869 | ✔ (`PkeyCtx` HKDF) | — | KAT (A.1); other hashes/modes **NE** |
| `X25519` | RFC 7748 | ✔ | — | KAT (§6.1), low-order-point rejection |
| `Ed25519` | RFC 8032 | ✔ | — | KAT (§7.1 test 1), tamper NEG |

3.5.10: outcome list identical to 4.1.1 (the suite output diffs only in the version string).

## 2. Parameter lengths (bytes; OpenSSL and liboqs agree)

| Alg | public | private (expanded / provider-managed) | ciphertext / signature | shared secret |
|---|---|---|---|---|
| ML-KEM-512 / 768 / 1024 | 800 / 1184 / 1568 | 1632 / 2400 / 3168 (OpenSSL: provider-managed, export via `"priv"`) | 768 / 1088 / 1568 | 32 |
| ML-DSA-44 / 65 / 87 | 1312 / 1952 / 2592 | 2560 / 4032 / 4896 | 2420 / 3309 / 4627 | — |
| SLH-DSA-*-128f / 128s | 32 | 64 | 17088 / 7856 | — |
| AES-256-GCM | key 32, nonce 12 (96-bit tested), tag 16 | — | ct = pt length | — |
| X25519 / Ed25519 | 32 / 32 | 32 / 32 | sig 64 | 32 |

Input restrictions observed: ML-DSA/SLH-DSA context ≤ 255 bytes (256 rejected by OpenSSL; liboqs wrapper enforces); ML-KEM ciphertext/key lengths exact; empty message signs/verifies; SLH-DSA/ML-DSA signature length exact (liboqs wrapper enforces; F1).
Representation differences: OpenSSL exposes seeds (`"seed"`), expanded private keys (`"priv"`), public (`"pub"`); liboqs exposes only the expanded private key (plus an ML-KEM derand seed API). PEM/DER/SPKI/PKCS#8 **NE**.

## 3. Standardization-status notes

* `ML-KEM`/`ML-DSA`/`SLH-DSA` are the finalized NIST names. liboqs README states these names are stable; `Kyber*` remain separate identifiers. Executed proof that Kyber ≠ ML-KEM although sizes match: `LIBOQS_INTEGRATION.md` §4.
* Dilithium and SPHINCS+ research variants: not executed.
* OpenSSL additionally offers hybrids (`X25519MLKEM768`, …). **Not used.** Hybrid composition belongs to Opus.

## 4. Proposed provider contract (for Opus review — NOT frozen)

Design inputs derived from evidence. Names are illustrative; `src/error.rs`, `src/secret.rs` are working prototypes of the error and secret types.

```rust
// nokitty-core (provider-independent) — proposal sketch
#[non_exhaustive] pub enum Algorithm { MlKem512, MlKem768, MlKem1024, MlDsa44, MlDsa65, MlDsa87,
                                       SlhDsa(SlhParams), Aes256Gcm, /* … closed enum, no strings */ }
pub enum Operation { Keygen, Encapsulate, Decapsulate, Sign, Verify, AeadSeal, AeadOpen, Hash, Xof, Kdf }
pub struct ProviderId(&'static str);                 // e.g. "openssl", "liboqs"
pub struct Capability { alg: Algorithm, op: Operation, provider: ProviderId,
                        class: Class /* Standard | Research | Deprecated | Disabled */ }

pub trait Provider {                                  // object-safe, no provider types in signatures
    fn id(&self) -> ProviderId;
    fn version(&self) -> ProviderVersion;             // linked-library version string + numeric id
    fn capabilities(&self) -> &[Capability];          // capability != authorization
    fn kem(&self, alg: Algorithm) -> Result<&dyn Kem, Error>;   // Err(Unsupported), never a substitute
    fn signer(&self, alg: Algorithm) -> Result<&dyn Signature, Error>;
    fn aead(&self, alg: Algorithm) -> Result<&dyn Aead, Error>;
}
pub trait Kem { fn generate(&self) -> Result<(PublicKey, PrivateKey)>;
                fn encapsulate(&self, pk: &PublicKey) -> Result<(Ciphertext, SharedSecret)>;
                fn decapsulate(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret>; }
// PrivateKey / SharedSecret: opaque, !Clone, redacted Debug, no Serialize, zeroize-on-drop; raw bytes only via an
// explicit, greppable `expose()` gated by policy. Public values are plain byte newtypes with validated length.
```

Rules each backing it with probe evidence:

1. **Capability ≠ authorization.** A `Policy` layer (Opus) filters `capabilities()`; the `Provider` trait itself exposes no "default". Probe: both providers report support for many algorithms we never intend to select.
2. **No silent substitution/downgrade.** Unsupported ⇒ `Err(UnsupportedAlgorithm)` (probe `kem.neg.unsupported-algorithm`); no fallback provider on failure.
3. **Validated newtypes.** Lengths are checked in Rust before any FFI call (liboqs requires it — F1/F3). Wrong-size ciphertext is an error; a modified well-formed ML-KEM ciphertext **must not** be an error (implicit rejection) — the contract must document this and the tests must assert it.
4. **Signature results** are three-valued internally (`Valid` / `Invalid` / `Malformed-error`) and externally a `Result<bool>`-like type that cannot be mistaken for success on error.
5. **AEAD:** fixed 16-byte tag (F4); nonce ownership is an open question (§6.5 of Findings); decryption failure returns no partial plaintext.
6. **Seeds/determinism** (`ikme`, `seed`, `deterministic`) live in a `#[cfg(test)]`/`kat` feature module, never in the default API.
7. **Provider lifecycle:** `init()` idempotent (verified); no global mutable configuration besides liboqs' RNG hook, which the contract should not expose.
8. **Threading:** adapters are `!Send + !Sync` until evidence exists (OpenSSL `EVP_PKEY` objects are generally shareable when immutable, but this was not tested; liboqs not tested).

Proposed error taxonomy (as implemented in `src/error.rs`): `ProviderUnavailable`, `UnsupportedAlgorithm`, `InvalidInputLength`, `InvalidKey`, `InvalidCiphertext`, `AuthenticationFailure`, `VerificationFailure`, `RandomnessFailure`, `Internal`. Missing from the prototype vs. the prompt's list: `PolicyAuthorizationFailure`, `NativeAllocationFailure`, `ProviderInitializationFailure` (no evidence-driven need arose; add with the contract). Error text is restricted to provider library/reason strings.

## 5. Research-provider isolation — requirements and executed evidence

Requirements derived (NK-PROV-019):
* R1 liboqs never in default provider selection; opt-in only.
* R2 Build-time reduction: `OQS_ALGS_ENABLED=STD`. Executed: 22 enabled vs 262 under `All`. A runtime allow-list is still required because STD retains Falcon and compiled-in-but-disabled identifiers remain *enumerable*.
* R3 Separate crate (`nokitty-oqs`) behind a default-off cargo feature; separate research executables for experimental algorithms.
* R4 Experimental/historical classes (Kyber, HQC, BIKE, FrodoKEM, McEliece, sntrup761, MAYO, CROSS, Falcon pending decision) are `Class::Research`; the policy layer rejects them unless a research feature **and** an explicit policy flag are present.
* R5 Process isolation recommended because liboqs aborts on RNG failure (F2) and can fault on malformed SLH-DSA signatures (F1).
Choice of final mechanism is deferred to Opus.

## 6. Cross-version note

OpenSSL 3.5.10 and 4.1.1 produced the same pass/observed outcomes for the 187 probes (including the FIPS 203 modulus check, X25519 low-order rejection, GCM tag-truncation acceptance and seed-retention behaviour). This is evidence of behavioural stability across these two releases for the tested operations only.

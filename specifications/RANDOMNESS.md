# Cryptographic Randomness

Status: PROPOSED (ADR-0101, ADR-0103; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted).

## 1. Sources

| Use | Source | Standard |
|---|---|---|
| ML-KEM KeyGen (d, z), Encaps (m) | OpenSSL DRBG inside the provider's library context | SP 800-90A Rev. 1 (OpenSSL 3's default is CTR_DRBG with AES-256-CTR; Agent 02 confirms this for the pinned version, U-RND-2); seeded from OS entropy by the OpenSSL seed source. No SP 800-90C conformance claim is made (SP 800-90C itself is final since 2025-09-25) |
| ML-DSA KeyGen (ξ), hedged signing (rnd) | Same | FIPS 204 Alg. 2 hedged variant |
| AES-GCM nonce (96 bit) | Same, drawn inside `AeadOps::seal` | SP 800-38D §8.2.2 (RBG-based construction) |
| AES key generation | Same | — |
| OS entropy (seeding the DRBG) | `getrandom(2)` on Linux; the platform CSPRNG elsewhere (OpenSSL seed source) | Entropy-source assessment per SP 800-90B is the OS vendor's claim, not NoKitty's |

## 2. Prohibited sources (operational code)

NoKitty operational code MUST NOT draw randomness from any of these:

- AI- or model-generated values;
- timestamps;
- PIDs or TIDs;
- addresses (ASLR);
- `rand::thread_rng`, or any non-cryptographic PRNG;
- hard-coded seeds;
- test fixtures.

NoKitty implements no RNG of its own [NK-CRYPTO-030].

## 3. Architectural decision: no RNG abstraction in the provider contract

The provider trait has no `random_bytes` method. Each random value is generated inside the provider,
in the same call that consumes it.

**Reason.** A separate RNG interface would let a caller, or a misconfigured provider combination, feed
randomness from one provider into another's operation. It would also invite caller-supplied nonces. Both
create avoidable failure modes, so keeping RNG usage internal removes them. If an application needs
random bytes, that is out of scope for v0.1.

## 4. Failure handling

1. DRBG failure is reported as `RandomnessFailure`. The operation fails. There is **no fallback**
   source [NK-ARCH-006].
2. Fork safety. OpenSSL 3 DRBGs reseed after `fork()` (fork detection in the RAND subsystem). Agent 02
   MUST confirm this against the pinned version and add a test: fork, generate in parent and child, and
   assert the outputs differ. Until the test exists, this property is an **unverified assumption**
   (U-RND-1).
3. Concurrency. Each OpenSSL library context has per-thread DRBG instances (public/private DRBGs per
   thread in OpenSSL 3), so concurrent operations need no NoKitty-level locking.

## 5. Test-only deterministic randomness [NK-INV-019]

KATs need deterministic inputs. The mechanisms:

| Need | Mechanism | Gate |
|---|---|---|
| ML-KEM KeyGen from (d, z) | Seed import, which is a production API and deterministic by definition | — |
| ML-KEM Encaps with a fixed m | OpenSSL `OSSL_KEM_PARAM_IKME` ("ikme") on the encapsulation context. Agent 02 MUST verify that the parameter exists in the pinned version. | `#[cfg(any(test, feature = "kat-internal"))]` |
| ML-DSA KeyGen from ξ | Seed import (production API) | — |
| ML-DSA deterministic signing | OpenSSL `deterministic=1`, or `test-entropy` on the signature context (`EVP_SIGNATURE-ML-DSA(7)`) | `#[cfg(any(test, feature = "kat-internal"))]` |
| AES-GCM fixed IV | Internal `seal_with_iv_for_kat` | `#[cfg(any(test, feature = "kat-internal"))]` |

Enforcement:

1. The feature name is `kat-internal`. It is never part of `default`, and no non-test crate depends on
   it.
2. CI step H-6 (`OPUS_TO_HAIKU_CONTRACT.md`) asserts that the feature is absent:
   `cargo tree -e features -p nokitty-cli --release` MUST NOT list `kat-internal`.
3. Deterministic functions return their results in a `KatOnly<T>` wrapper that the public `nokitty`
   facade cannot accept as input, so KAT outputs cannot flow into operational APIs.

# Digital Signature Architecture

Status: PROPOSED (ADR-0102; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Standards: FIPS 204 (ML-DSA, final 2024-08-13), FIPS 205 (SLH-DSA,
v0.2), RFC 8032 (Ed25519, legacy verification only).

**Errata notice.** The FIPS 204 errata spreadsheet was last revised 2026-07-31. The reported items are
editorial (Power2Round pseudocode, Appendix A). Agent 03 reviews them before release (U-SIG-1).

## 1. Permitted mechanisms (v0.1)

| Mechanism | Classification | Operations |
|---|---|---|
| `ml-dsa-65`, `ml-dsa-87` (pure) | APPROVED | KeyGen, Sign, Verify, import/export |
| `ml-dsa-44` (pure) | APPROVED_RESTRICTED | Through an explicit rule only |
| `hash-ml-dsa-*` (prehash) | DISABLED | — |
| SLH-DSA (12 sets) | DISABLED (v0.1); planned APPROVED_RESTRICTED in v0.2 | — |
| `ed25519` | LEGACY_READ_ONLY (implementation not required for v0.1) | Verify only |

## 2. Pure versus prehash

FIPS 204 §5.4 defines HashML-DSA, which signs `PH(M)` with a domain-separated prefix (byte 1 plus the
hash OID). Its signatures are **not** interchangeable with pure ML-DSA signatures over the same
message. A verifier for one mode rejects the other mode's signatures.

- NoKitty v0.1 supports **pure only**. The OpenSSL default provider implements only pure ML-DSA
  (`EVP_SIGNATURE-ML-DSA(7)`: "OpenSSL does not support Pre Hash ML-DSA Signature Generation").
- The OpenSSL options `message-encoding=0` (raw M′, documented "for testing") and `mu` (external μ) are
  **prohibited** in NoKitty operational code. They bypass the FIPS 204 Alg. 2 message encoding
  `M′ = 0 ‖ |ctx| ‖ ctx ‖ M`, and with it domain separation.
- The external-μ mode is the FIPS 204 mechanism for signing large or streamed messages. It is deferred
  (v0.2, ADR required), because it splits the signing computation across a trust boundary.

## 3. Context strings and domain separation

1. FIPS 204 ctx: at most 255 bytes, bound into M′.
2. NoKitty requires a **non-empty** context by default: `SignatureContext::new(ctx)` with
   1 ≤ |ctx| ≤ 255. The recommended structure is an ASCII purpose label, for example
   `nokitty.cli.detached.v1`.
3. An empty ctx is permitted only through `SignatureContext::empty_for_interoperability()`, for
   verifying signatures from signers that use none (the OpenSSL default is empty).
4. The verifier MUST use the same context as the signer. A mismatch is simply `InvalidSignature`.
5. Contexts are public and are not secret.

## 4. Key generation, signing and verification

| Step | Rule |
|---|---|
| KeyGen | Provider DRBG ξ (32 B). Handle bound to the parameter set. |
| Sign | Hedged ML-DSA.Sign (FIPS 204 Alg. 2, with rnd from the DRBG). Deterministic signing (`deterministic=1`) is KAT-only (NK-INV-019). |
| Message handling | One-shot. ≤ 64 MiB (`RESOURCE_LIMITS.md`); above that, `ResourceLimitExceeded`. Never truncated. |
| Signature encoding | The raw FIPS 204 `sigEncode` byte string, exact length. There is no NoKitty wrapper and no embedded algorithm id. |
| Public key encoding | SPKI per RFC 9881 (`KEY_FORMATS.md`) |
| Private key | Seed (32 B), PKCS#8 seed-only |
| Verify | See §5 |

## 5. How a verifier determines the expected algorithm [NK-INV-009]

1. The **caller's protocol** states the expected algorithm, for example the CLI flag or the application
   configuration. Signature bytes carry no algorithm identifier, so an attacker cannot choose the
   algorithm through them.
2. The verification key's algorithm is fixed by its SPKI OID at import.
3. `verify(expected, key, msg, ctx, sig)` performs these checks in order, rejecting at the first failure:
   1. `key.algorithm() == expected`, else `KeyUsageViolation`. The provider is not called.
   2. `len(sig)` equals the exact length for `expected`, else `InvalidSignature`. The provider is not
      called.
   3. Policy authorizes (`expected`, Verify, provider, key state).
   4. The provider verifies.
   5. Any non-`Ok` result is mapped to `InvalidSignature`.
4. Tests:
   - `nk_inv_009_verifier_expected_algorithm_overrides_key_metadata` (ML-DSA-44 key offered where
     ML-DSA-87 is expected: rejected with zero provider calls);
   - `nk_inv_006_wrong_length_signature_rejected_before_provider`;
   - `nk_inv_006_invalid_signature_never_succeeds`.

Signature validity proves only that the holder of the corresponding private key signed `M` under `ctx`.
It says nothing about who that holder is, or what they are authorized to do (`TRUST_MANAGEMENT.md` §2).

## 6. Key usage restrictions

Signing keys have usage {Sign} plus seed export. Verification keys have usage {Verify}. The same seed
never serves two parameter sets or two algorithms. Trust-anchor, policy-authorization, recovery and
release-signing keys are distinct key pairs (`KEY_LIFECYCLE.md` §2).

## 7. Resource limits

Verification work is bounded (no rejection loop). The sizes are exact (§4). NoKitty applies no
per-call rate limiting (`RESOURCE_LIMITS.md` §3).

## 8. Malformed input behavior

| Input | Result |
|---|---|
| Signature of wrong length | `InvalidSignature` (no provider call) |
| Signature of right length with invalid encoding (hint-count overflow, z out of range) | `InvalidSignature`, from the provider; FIPS 204 sigDecode/Verify rejects it |
| Public key of wrong length or wrong OID | `InvalidKey` / `UnknownAlgorithmIdentifier` at import |
| ctx longer than 255 | `InvalidInputLength` at `SignatureContext::new` |

## 9. Known limitations

- **Signing timing.** The rejection loop leaks the iteration count. FIPS 204 §3.6 and the
  specification's analysis treat this as non-exploitable, because rejected candidates are independent
  of the accepted signature. This is a heuristic argument, recorded in `MATHEMATICAL_SECURITY_MODEL.md`.
- **Fault attacks.** Deterministic signing is vulnerable to fault attacks. Hedged signing reduces the
  risk but does not eliminate it. Hardware fault injection is out of scope (`THREAT_MODEL.md` §8).
- **Strong unforgeability.** ML-DSA is designed for SUF-CMA. Applications MUST NOT rely on signature
  uniqueness as an identifier. Hedged signing produces a different signature each time.

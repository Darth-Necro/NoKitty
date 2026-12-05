# Post-Quantum Key Establishment (ML-KEM)

Status: PROPOSED (ADR-0102; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Standard: FIPS 203 (final 2024-08-13). Guidance: NIST SP 800-227
(final 2025-09-18), *Recommendations for Key-Encapsulation Mechanisms*.

**Errata notice.** On 2025-11-17 NIST noted an issue in FIPS 203 that will be corrected in a future
update, with details in an errata spreadsheet that this session could not read. Agent 03 MUST review
the spreadsheet before v0.1 release (U-KEM-1). The release is blocked only if an erratum affects
`ML-KEM.Encaps`, `ML-KEM.Decaps` or the §7 input checks.

## 1. What ML-KEM is and is not

| Concept | Is ML-KEM it? |
|---|---|
| Key-encapsulation mechanism (KEM): IND-CCA2 secure under MLWE in the ROM (`MATHEMATICAL_SECURITY_MODEL.md` §4) | **Yes** |
| Key agreement (both parties contribute) | No. Only the encapsulator chooses the secret. |
| Authenticated key establishment | No. ML-KEM authenticates nobody. The recipient learns nothing about who encapsulated. |
| Encryption scheme for messages or files | No. It produces a 32-byte shared secret. A complete scheme needs a KDF, an AEAD and authentication (`ENCRYPTED_DATA_FORMATS.md`). |

NoKitty documentation and CLI help MUST NOT call `kem encapsulate` "encryption" [NK-ARCH-013].

## 2. Operations

| Operation | Inputs | Outputs | Validation |
|---|---|---|---|
| KeyGen | Algorithm (`ml-kem-768` / `ml-kem-1024`; `ml-kem-512` restricted) | `(ek handle, dk handle)` | Provider draws (d, z) from its DRBG |
| Import `ek` | Raw `ek`, or SPKI (`KEY_FORMATS.md`) | `ek` handle | Exact length; **FIPS 203 §7.2 modulus check** (NoKitty and provider) |
| Import `dk` | 64-byte seed | `dk` handle | Exact length. FIPS 203 §7.3 checks are not needed for seed-derived keys, because the key is regenerated internally. |
| Encaps | `ek` handle | `(ct, K)`: `ct` of exact length, `K` 32 bytes | Provider draws m |
| Decaps | `dk` handle, `ct` | `K` (32 bytes) | `ct` exact length checked **before** the provider is called. No other observable validation. |

## 3. Usage restrictions

1. A KEM key pair has usage {Encapsulate, Decapsulate} only. It is never used for signatures or as a
   symmetric key [NK-INV-008].
2. One `dk` per purpose. The application binds purpose via the KDF `info` (§6), not by reusing keys
   across protocols.
3. `K` MUST NOT be used directly as an AEAD key, MAC key or nonce. It MUST pass through HKDF with
   canonical `info` (§6), following SP 800-227's guidance that the shared secret be processed by a
   key-derivation step before use.

## 4. Input validation (normative)

1. **Encapsulation key (FIPS 203 §7.2).**
   - Type check: `len(ek) == 384k+32`.
   - Modulus check: every 12-bit coefficient of `ek[0:384k]` is `< 3329`.
   - NoKitty runs both checks in `nokitty-core` before the provider is reached. The reference
     implementation is `fips203::check_encapsulation_key`, tested at the boundaries 3328, 3329 and
     4095 for every parameter set and coefficient position class.
   - Providers also check. Defense in depth means a provider regression does not silently accept
     malformed keys.
2. **Ciphertext.** `len(ct)` must equal the exact Table 3 length, checked before the provider call.
   **No other check is visible to the caller.**
3. **Decapsulation key.** Only seeds are imported, so the §7.3 hash check `H(ek) == h` is satisfied by
   construction. Providers that import expanded keys MUST perform it. NoKitty never imports expanded keys.

## 5. Implicit rejection (normative)

FIPS 203 ML-KEM.Decaps (Alg. 18) re-encrypts and compares. On mismatch it returns
`K̄ = J(z‖c)`, a pseudorandom value, instead of an error. Therefore:

1. `decapsulate` returns `Ok(SharedSecret)` for **every** correctly sized ciphertext. A modified
   ciphertext yields an unrelated secret, which makes the *subsequent* AEAD or key confirmation fail.
2. NoKitty MUST NOT add any signal that distinguishes the two outcomes: no error, no flag, no log and no
   timing branch.
3. Applications MUST NOT assume that tampering produces a decapsulation error. Tampering is detected
   only by authenticated use of the derived key.
4. Provider conformance:
   - OpenSSL computes `K̄` unconditionally ("Computed even on success to avoid side-channel leaks",
     `crypto/ml_kem/ml_kem.c`).
   - The provider self-test (`PROVIDER_CONTRACT.md` §4) checks that tampered `ct` yields `Ok` with a
     different `K`.
   - The FIPS-mandated `K̄` value is checked by ACVP `encapDecap` vectors, including invalid-ciphertext
     cases (`VERIFICATION_STRATEGY.md` §4).

## 6. Shared-secret ownership and derivation

- `K` is returned as `SharedSecret` (`Secret<[u8; 32]>`, `SECRET_HANDLING.md`). The caller owns it.
- The canonical next step is `hkdf_derive(alg, ikm = K, salt, InfoFields { purpose, algorithms:
  [kem_alg, target_alg], protocol_version, output_len, context })`. That binds the KEM parameter set
  and the target algorithm into the derived key (`KEY_DERIVATION.md` §5).
- **Ciphertext binding.**
  - In FIPS 203, `(K, r) = G(m ‖ H(ek))`. The ciphertext is a deterministic function of `(ek, m, r)`.
    `Decaps` releases `K` only if re-encryption reproduces `c`; otherwise it releases `K̄ = J(z ‖ c)`.
  - Unlike round-3 Kyber, FIPS 203 does **not** hash `c` into `K`. `K` therefore binds `ek` (through
    `H(ek)`), and binds `c` only indirectly, through re-encryption.
  - Protocols that need explicit transcript binding (for example against re-encapsulation or
    key-reuse issues across contexts) MUST include `ct` and `ek` (or `H(ek)`) in the HKDF `context` field.
  - This is a *protocol* requirement. v0.1 ships no protocol.

## 7. Randomness

KeyGen and Encaps use the provider DRBG (`RANDOMNESS.md`). Caller-supplied m or (d, z) exist only
behind `kat-internal` (NK-INV-019).

## 8. Error handling

| Condition | Kind |
|---|---|
| Wrong `ek` or `ct` length | `InvalidInputLength` |
| §7.2 modulus failure | `InvalidKey` |
| Key handle for another algorithm | `KeyUsageViolation` |
| Policy denial | `PolicyDenied` / `UnauthorizedAlgorithm` |
| DRBG failure on Encaps | `RandomnessFailure` |
| Anything else from the provider | `InternalProviderFailure` |

## 9. Interoperability

- KAT conformance: NIST ACVP ML-KEM `keyGen` and `encapDecap` vector sets (`VERIFICATION_STRATEGY.md` §4).
- Cross-provider (research build): OpenSSL `ek` → liboqs Encaps → OpenSSL Decaps must give equal `K`,
  and the reverse direction too. Both code bases implement FIPS 203 final, which is required. Pre-FIPS
  "Kyber" is a different function and is never accepted.

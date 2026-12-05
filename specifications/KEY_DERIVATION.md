# Key Derivation and Domain Separation

Status: PROPOSED (ADR-0102; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Executable form: `reference-models/nokitty-refmodel/src/kdf_info.rs`.

## 1. Permitted KDFs

| KDF | Standard | Use |
|---|---|---|
| HKDF-SHA-256 / SHA-384 / SHA-512 | RFC 5869 (Informational; one erratum reported, none verified). It is the two-step KDF of SP 800-56C Rev. 2 §5, HMAC-based extract plus SP 800-108 feedback-mode expand. | Deriving symmetric keys from KEM shared secrets or other uniformly random secrets |

Prohibited:

- password-based KDFs (no PBKDF2, scrypt or Argon2 in v0.1);
- raw hashes as KDFs (`SHA-256(secret‖label)`);
- SHAKE as an ad-hoc KDF;
- any custom formula.

NIST announced on 2026-01-06 that SP 800-56C will be revised to cover KEM shared secrets and KMAC. Track
the revision; it changes nothing in v0.1.

## 2. Inputs

| Input | Requirement |
|---|---|
| IKM | A secret with full entropy for its length: an ML-KEM shared secret (32 B), or a key NoKitty generated. Never a password or other low-entropy secret. |
| Salt | Explicit argument. It may be empty only through the explicitly named `Salt::none()`; RFC 5869 §3.1 treats an empty salt as HashLen zero bytes. When the protocol has a public random or unique value (session id, ciphertext hash), it SHOULD be the salt. |
| `info` | **Must** be the canonical encoding of §5 |
| L | 1 ≤ L ≤ 255·HashLen. NoKitty also requires L ≥ the target key length, and L equal to the `output_len` field encoded in `info` (checked). |

## 3. Security basis

- HKDF's extract step is a computational randomness extractor under the assumption that HMAC is a
  good extractor and PRF. Its expand step is a PRF-based variable-length expansion (Krawczyk, "Cryptographic
  Extraction and Key Derivation: The HKDF Scheme", CRYPTO 2010).
- For IKM that is already uniformly random, such as an ML-KEM shared secret, the extract step is a PRF
  application keyed by the salt. Security then reduces to HMAC's PRF security.
- Output keys for distinct `info` values are computationally independent, assuming HMAC is a PRF. That
  is the basis of key separation below.

## 4. Key separation rules [NK-INV-008]

1. Every derived key has exactly one *purpose label* encoded in `info`.
2. Two keys for different purposes MUST be derived with different `info`. The canonical encoding
   guarantees this whenever any field differs (injectivity, §5).
3. A provider permitting a key to be used for several operations is never a justification. NoKitty's
   key wrappers carry one usage set.
4. Intermediate values: HKDF's PRK stays inside the provider (one-shot extract-and-expand call). The
   output is a `Secret<Vec<u8>>`.

## 5. Canonical `info` encoding (normative)

```
info = "NOKITTY-KDF" || 0x01
    || u16be(len(purpose))  || purpose          ; [a-z0-9.-]{1,64}
    || u16be(len(algs))     || algs             ; canonical ids joined by ","
    || u16be(protocol_version)
    || u16be(output_len)
    || u16be(len(context))  || context          ; 0..=512 bytes
total ≤ 1024 bytes
```

Properties:

- **Injective.** The field order is fixed and every variable field has an explicit length. Tested over
  an adversarial corpus of 5 purposes × 4 algorithm sets × 6 contexts × 3 versions × 3 lengths, with no
  collisions (`injective_over_adversarial_corpus`).
- **Algorithm binding.** The KEM and target algorithm identifiers are inside `info`, so a key derived
  for `aes-256-gcm` under `ml-kem-768` differs from one derived under `ml-kem-1024`. This is downgrade
  resistance at the key level (`DOWNGRADE_RESISTANCE.md` §5.4).
- **Version binding.** `protocol_version` separates format and protocol versions.
- **Length binding.** `output_len` prevents a truncated longer key from equaling a shorter key derived
  for another purpose.
- **Stable layout.** A byte-exact test (`layout_is_stable`) pins the layout. Changing it requires a new
  encoding version byte.

This is an encoding of HKDF's `info` parameter. It is not a new KDF.

## 6. Signature domain separation

ML-DSA uses its FIPS 204 `ctx`, not HKDF (`DIGITAL_SIGNATURES.md` §3). The purpose-label syntax is
the same.

## 7. Failure behavior

| Failure | Kind |
|---|---|
| Invalid purpose, empty algorithm list, context or info too long | `InvalidInputLength` |
| L out of range or not equal to `output_len` | `InvalidInputLength` |
| Provider failure | `InternalProviderFailure` |

There is no fallback to another hash.

## 8. Original constructions

None. Any proposed new derivation construction is research-only (`research/RESEARCH_CHARTER.md`).

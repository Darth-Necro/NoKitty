# NoKitty Algorithm Authorization Registry

| Field | Value |
|---|---|
| Document | `specifications/ALGORITHM_REGISTRY.md` |
| Registry version | `nokitty-registry-v0.1.0` |
| Status | PROPOSED by Agent 03 (ADR-0102 accepted by the owner 2026-12-04; this document itself is not separately accepted). Release scope is owner authority (ADR-0110). |
| Executable form | `reference-models/nokitty-refmodel/src/registry.rs`, `src/ids.rs` (snapshot test `nk_inv_002_classification_table_snapshot`) |
| Date | 2026-12-04 |

Normative keywords MUST, MUST NOT, SHOULD, MAY follow RFC 2119 / RFC 8174.

## 1. Identifiers

1. Every algorithm has exactly one canonical identifier: ASCII lowercase, hyphenated, and including the
   parameter set (`ml-kem-768`, never `ml-kem` plus a separate `768`). Parsing is exact and
   case-sensitive. No aliases (`kyber768`, `ML-KEM-768`, `mlkem768` are not identifiers) [NK-CRYPTO-001].
2. An unrecognized identifier never maps to an algorithm. It produces `UnknownAlgorithmIdentifier`
   [NK-INV-001, NK-INV-010].
3. In encodings that carry an OID (SPKI, PKCS#8), the OID is matched by exact arc equality against
   the table in §4 (`reference-models/nokitty-refmodel/src/oid.rs`).
4. The identifier names the algorithm and its parameter set, nothing else. Mode (pure versus prehash) is
   part of the identifier (`ml-dsa-65` versus `hash-ml-dsa-65-sha512`), because the two modes are
   not interoperable (FIPS 204 §5.4).

## 2. Classifications

| Classification | Meaning | Operations that may be authorized |
|---|---|---|
| `APPROVED` | Suitable for new protection. May appear in built-in default policies. | All operations that apply to the family |
| `APPROVED_RESTRICTED` | Sound, but limited to stated contexts. Never in a default policy. Usable only through a policy rule that names it explicitly. | Those named by an explicit rule |
| `LEGACY_READ_ONLY` | Processing existing artifacts only. | Consuming only: `Verify`, `Decapsulate`, `Open`, `ImportPublicKey` |
| `RESEARCH_ONLY` | Executes only under a Research-mode policy with a Research-class provider. | Research mode only |
| `DEPRECATED` | Being withdrawn. | Consuming only, through an explicit rule |
| `DISABLED` | Never executes. | None |
| `UNKNOWN` | Not classified. Never executes (fail closed). | None |

Availability, meaning a provider can perform an operation, is recorded separately: in the provider capability
report (`PROVIDER_CONTRACT.md` §4). It never implies authorization [NK-ARCH-005, NK-INV-002]. Each
registry row also records the basis for its classification:

- `Security`: a security judgement.
- `ReleaseScope`: a scope decision; the mechanism may be sound.
- `NoFinalSpecification`: no finalized specification exists for NoKitty's use.

## 3. v0.1 registry

Columns:

- **Cat.**: NIST PQC security category, from FIPS 203 §8, FIPS 204 §4 and FIPS 205 §11.
- **Default**: whether the algorithm is in the built-in policy `nokitty-default` v1. That policy also
  sets `min_category = 3`.

| Canonical id | Specification | Family | Cat. | Classification | Basis | Default | Rationale |
|---|---|---|---|---|---|---|---|
| `ml-kem-512` | FIPS 203 | KEM | 1 | APPROVED_RESTRICTED | Security | no | NIST-approved. Category 1 margin is the thinnest; restricted to explicit interoperability use. |
| `ml-kem-768` | FIPS 203 | KEM | 3 | APPROVED | Security | yes | Default KEM. The same parameter set is used by RFC 10024 (TLS) and RFC 9935/9936 (X.509/CMS). |
| `ml-kem-1024` | FIPS 203 | KEM | 5 | APPROVED | Security | yes | Higher margin, for long-lived confidentiality. |
| `ml-dsa-44` | FIPS 204 | Signature | 2 | APPROVED_RESTRICTED | Security | no | Category 2. Explicit opt-in only. |
| `ml-dsa-65` | FIPS 204 | Signature | 3 | APPROVED | Security | yes | Default signature algorithm. |
| `ml-dsa-87` | FIPS 204 | Signature | 5 | APPROVED | Security | yes | Long-lived signatures and trust anchors. |
| `hash-ml-dsa-{44,65,87}-sha512` | FIPS 204 §5.4 | Signature | 2/3/5 | DISABLED | ReleaseScope | no | The OpenSSL 3.5+ default provider does not implement prehash ML-DSA (`EVP_SIGNATURE-ML-DSA(7)`). No v0.1 use case. |
| `slh-dsa-{sha2,shake}-{128,192,256}{s,f}` (12 sets) | FIPS 205 | Signature | 1/3/5 | DISABLED | ReleaseScope | no | Sound, conservative hedge against lattice failure (`MATHEMATICAL_SECURITY_MODEL.md` §6). Planned `APPROVED_RESTRICTED` for v0.2 (trust anchors, release signing). Not needed for the v0.1 scope. |
| `aes-256-gcm` | FIPS 197, SP 800-38D | AEAD | — | APPROVED | Security | yes | 96-bit random nonce with a per-key invocation budget (`AUTHENTICATED_ENCRYPTION.md`). |
| `sha-256`, `sha-384`, `sha-512` | FIPS 180-4 | Hash | — | APPROVED | Security | yes | General hashing. Length extension is documented (§5). |
| `sha3-256`, `sha3-512` | FIPS 202 | Hash | — | APPROVED | Security | yes | Hash family with a structure independent of SHA-2. |
| `shake128`, `shake256` | FIPS 202 | XOF | — | APPROVED_RESTRICTED | Security | no | The caller must state the output length. Minimum output is 32 bytes for SHAKE128 and 64 bytes for SHAKE256 when used for collision resistance at categories 1 and 5 respectively. |
| `hkdf-sha-256`, `hkdf-sha-384`, `hkdf-sha-512` | RFC 5869; SP 800-56C Rev. 2 (two-step) | KDF | — | APPROVED | Security | yes | `info` MUST be the canonical encoding (`KEY_DERIVATION.md` §5). |
| `x25519` | RFC 7748 | Key agreement | — | DISABLED | ReleaseScope | no | Quantum-vulnerable on its own. Only meaningful as a hybrid component, and hybrids are deferred (`HYBRID_CRYPTOGRAPHY.md`). |
| `ed25519` | RFC 8032 | Signature | — | LEGACY_READ_ONLY | Security | no | Quantum-vulnerable. NIST IR 8547 (final 2026-10-27) deprecates quantum-vulnerable signatures after 2030 and disallows them after 2035. NoKitty never creates new Ed25519 signatures. Implementing verification is not required for v0.1. |
| `x25519-ml-kem-768` | No final general-purpose specification (§6) | Hybrid KEM | 3 | RESEARCH_ONLY | NoFinalSpecification | no | RFC 10024 specifies X25519MLKEM768 only inside the TLS 1.3 key schedule. No final RFC defines a general-purpose combiner for NoKitty's use (`HYBRID_CRYPTOGRAPHY.md`). |

### 3.1 Minimal approved initial set (v0.1) and justification

`ml-kem-768`, `ml-kem-1024`, `ml-dsa-65`, `ml-dsa-87`, `aes-256-gcm`, `sha-256`, `sha-384`, `sha-512`,
`sha3-256`, `sha3-512`, `hkdf-sha-256`, `hkdf-sha-384`, `hkdf-sha-512`.

Each item is justified as follows.

1. **One post-quantum KEM family and one post-quantum signature family, both FIPS-final.** Each has two
   parameter sets, at categories 3 and 5, so that policy can raise the floor without any change to the
   algorithm family. That is implementation and parameter agility inside v0.1.
2. **Category 3 as the default floor.** The built-in policy uses `min_category = 3`. Category 1/2 sets
   remain usable through an explicit restricted rule for interoperability only. This hedges against
   incremental improvements in lattice attacks: category 3 retains margin if, for example, core-SVP
   estimates fall by a constant factor (`MATHEMATICAL_SECURITY_MODEL.md` §4.4).
3. **One AEAD.** AES-256-GCM is FIPS-approved and implemented in every candidate provider. ChaCha20-Poly1305
   is not NIST-approved and is not needed.
4. **Hashes and KDFs from two structurally different families (SHA-2, SHA-3).** This allows hash agility
   without a new KDF construction.
5. **Nothing classical is approved for producing operations.** Quantum-vulnerable mechanisms are never
   `APPROVED` (enforced by the test `quantum_vulnerable_algorithms_are_never_approved_for_production`).

## 4. Object identifiers

The values come from the NIST Computer Security Objects Register (CSOR), RFC 8410 and RFC 8619. They are
encoded in `reference-models/nokitty-refmodel/src/ids.rs` and round-trip tested. The DER encodings of
`sha-256` and `ed25519` are tested against bytes published in RFC 8017 §9.2 and RFC 8410.

| Canonical id | OID |
|---|---|
| `ml-kem-512` / `768` / `1024` | 2.16.840.1.101.3.4.4.1 / .2 / .3 |
| `ml-dsa-44` / `65` / `87` | 2.16.840.1.101.3.4.3.17 / .18 / .19 |
| `slh-dsa-sha2-128s` … `slh-dsa-shake-256f` | 2.16.840.1.101.3.4.3.20 … .31 (FIPS 205 order) |
| `hash-ml-dsa-44/65/87-sha512` | 2.16.840.1.101.3.4.3.32 / .33 / .34 |
| `aes-256-gcm` | 2.16.840.1.101.3.4.1.46 |
| `sha-256` / `384` / `512` | 2.16.840.1.101.3.4.2.1 / .2 / .3 |
| `sha3-256` / `sha3-512` | 2.16.840.1.101.3.4.2.8 / .10 |
| `shake128` / `shake256` | 2.16.840.1.101.3.4.2.11 / .12 |
| `hkdf-sha-256` / `384` / `512` | 1.2.840.113549.1.9.16.3.28 / .29 / .30 |
| `x25519` / `ed25519` | 1.3.101.110 / 1.3.101.112 |

**Verification limitation.** csrc.nist.gov was not reachable from this session. The CSOR arcs above
were taken from the FIPS documents and the X.509 RFCs (RFC 9881 for ML-DSA, RFC 9935 for ML-KEM, and
RFC 9909 for SLH-DSA). Agent 01 MUST re-verify them against the CSOR page when the network allows
(`OPUS_TO_HAIKU_CONTRACT.md` H-9).

## 5. Per-algorithm contracts

Each family has a full contract in its own specification. In summary:

| Algorithm | Key requirements | Input requirements | Output requirements | Permitted contexts | Prohibited contexts | Known limitations |
|---|---|---|---|---|---|---|
| ML-KEM-768/1024 | Generated by provider DRBG, or imported as a 64-byte (d‖z) seed, or an encapsulation key passing FIPS 203 §7.2 checks | ek and ct exact lengths (Table 3); the §7.2 modulus check is always performed | ct exact length; 32-byte shared secret as `SharedSecret` | Key establishment inside an authenticated protocol. Shared secret goes through HKDF. | Used alone as "encryption". Shared secret used directly as an AEAD key without a KDF. | Implicit rejection gives no error on tampering. No sender authentication. |
| ML-DSA-65/87 | Generated, or imported as a 32-byte ξ seed | Message up to 64 MiB one-shot; ctx 1–255 bytes (empty only via the explicit interop constructor) | Signature of exact length (Table 2) | Pure mode, hedged signing | Prehash mode; deterministic signing outside KAT builds | No non-repudiation beyond the trust model. Rare signing rejection-loop timing (FIPS 204 §3.6). |
| AES-256-GCM | 32-byte key, generated or imported | Nonce supplied by the provider; plaintext up to 64 MiB; AAD up to 64 KiB | 12-byte nonce, ciphertext, 16-byte tag | One-shot messages | Caller-supplied nonces. Truncated tags. More than 2^32 seals per key. | Nonce misuse is catastrophic (key-recovery of H; Joux 2006). |
| SHA-2 | — | Streaming, any length | Digest | Hashing, HKDF/HMAC | Secret-prefix MAC (`H(k‖m)`), because of length extension | Length extension |
| SHA-3 | — | Streaming | Digest | Hashing | — | — |
| SHAKE | — | Explicit output length | Up to 64 KiB | XOF uses named in a rule | Used as a KDF without domain separation | — |
| HKDF | IKM: a KEM shared secret or a high-entropy secret. Not a password. | Canonical `info`; salt explicit | 1 ≤ L ≤ 255·HashLen | Key derivation | Password hashing | RFC 5869 extraction assumptions (`KEY_DERIVATION.md` §3) |

## 6. Change control

1. Any change to §3 creates a new registry version (`nokitty-registry-vX.Y.Z`). The change requires an
   ADR, updates to `registry.rs` and its snapshot test, and an entry in
   `ARCHITECTURE_REQUIREMENTS.md`.
2. Raising a classification (for example `DISABLED` to `APPROVED_RESTRICTED`) requires evidence:
   - a final specification;
   - provider KATs that pass at Level 3 (`VERIFICATION_STRATEGY.md`);
   - an updated mathematical-model entry.
3. Lowering a classification (deprecation or disabling) MAY be done on security grounds alone. It takes
   effect at the next release. It never reactivates anything [NK-INV-014].
4. Intelligence records never change the registry automatically (`CRYPTOGRAPHIC_INTELLIGENCE.md` §5).

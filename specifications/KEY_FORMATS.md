# Key Representation and Serialization

Status: PROPOSED (ADR-0106; pending owner acceptance; an agent does not accept its own ADR, `docs/decisions/README.md`). No proprietary key format is introduced.

## 1. Evaluated representations

| Representation | Standard | v0.1 decision |
|---|---|---|
| SubjectPublicKeyInfo (DER) | RFC 5280 §4.1.2.7 | **Public-key interchange format** |
| ML-KEM in SPKI | RFC 9935 (March 2026, Proposed Standard). Companion: RFC 9936, ML-KEM in CMS. | Approved: `AlgorithmIdentifier` = id-alg-ml-kem-{512,768,1024} with **parameters absent**; `subjectPublicKey` = the raw FIPS 203 `ek` |
| ML-DSA in SPKI | RFC 9881 (October 2025, Proposed Standard) | Approved: id-ml-dsa-{44,65,87}, parameters absent; raw FIPS 204 `pk` |
| SLH-DSA in SPKI | RFC 9909 (December 2025, Proposed Standard) | v0.2 |
| OneAsymmetricKey / PKCS#8 (DER) | RFC 5958 (obsoletes RFC 5208) | **Private-key interchange format** |
| ML-KEM private key in PKCS#8 | RFC 9935 private-key `CHOICE` | **`seed` form only** (64 bytes). `expandedKey` and `both` are **rejected on import** and never produced. |
| ML-DSA private key in PKCS#8 | RFC 9881 private-key `CHOICE` | **`seed` form only** (32 bytes). `expandedKey` and `both` are rejected and never produced. |
| PEM | RFC 7468 (§10 SPKI `PUBLIC KEY`; §11 PKCS#8 `PRIVATE KEY`) | Approved as textual armor. Strict: exact labels, base64 per RFC 4648 with no other characters, one object per file. Verified erratum 4508 applies: BEGIN/END labels are matched case-sensitively. |
| Encrypted PKCS#8 (PBES2) | RFC 5958 / RFC 8018 | **Deferred** (v0.2, after a password-KDF decision: scrypt is not NIST-approved; PBKDF2 parameters need policy) |
| Raw FIPS encodings | FIPS 203/204 | Provider boundary only (`PROVIDER_CONTRACT.md` §1) and the CLI flag `--raw` for interop testing |
| Provider-specific forms (OpenSSL `seed-priv`, `priv-only`, `oqskeypair`, `bare-*`) | OpenSSL `EVP_PKEY-ML-KEM(7)`, `EVP_PKEY-ML-DSA(7)` | Never accepted, never produced |

**Verification limitation.** The ASN.1 module text of RFC 9881 and RFC 9935, including the exact
private-key `CHOICE` tags, could not be fetched in this session: rfc-editor.org was unreachable, and
publication was confirmed through search results only. Agent 02 MUST implement the private-key
`CHOICE` encoding from the RFC text itself, and test it against OpenSSL's seed-only PKCS#8 output
(`ml-kem.output_formats=seed-only`), which implements the same RFCs. Mismatch → stop and escalate
(OPUS_TO_SONNET_CONTRACT.md §8, item C-2).

## 2. Why seed-only private keys

1. **Smallest secret, canonical.**
   - The seed determines the key pair (FIPS 203 Alg. 16 ML-KEM.KeyGen_internal(d, z); FIPS 204 Alg. 6
     ML-DSA.KeyGen_internal(ξ)).
   - One secret has one encoding, so no consistency check between seed and expanded key is needed
     (RFC 9881 and RFC 9935 discuss the risks of the `both` form).
2. **Provider portability without exposing implementation internals.** Any FIPS-conforming provider
   regenerates the identical key pair from the seed.
3. **Consequence.** A key that exists only in expanded form cannot be imported. Such keys can come from
   providers that discard seeds, and some HSMs do this. This limitation is accepted and documented.

## 3. Import rules [NK-FMT-*]

1. **Parsing.** NoKitty uses a strict DER parser in `nokitty-core`. Parsing is not done by the
   provider.
   - Definite lengths only, minimally encoded.
   - No trailing bytes after the outer `SEQUENCE`.
   - No unknown fields.
   - Limits as in `RESOURCE_LIMITS.md` §2.
2. **Algorithm binding.**
   - The `AlgorithmIdentifier` OID is matched exactly (`oid.rs`).
   - `parameters` MUST be absent. NULL present means rejection.
   - The OID fixes the `Algorithm`, and the handle is bound to it permanently.
   - An unknown OID produces `UnknownAlgorithmIdentifier`. Nothing is guessed from the key length.
3. **Length binding.** The inner key length MUST equal the exact length for that OID's parameter set.
4. **Public-key validation.**
   - ML-KEM `ek`: the FIPS 203 §7.2 type and modulus checks, run by NoKitty
     (`fips203::check_encapsulation_key`) **and** by the provider.
   - ML-DSA `pk`: the length check. FIPS 204 defines no public-key validation beyond encoding, and the
     `t1` coefficients are 10-bit values, so any bit pattern decodes.
5. **Private-key validation.** The seed length must be exact. After import, NoKitty derives the public
   key and, when the caller supplied an expected public key, compares the two (`KeyPairMismatch` →
   `InvalidKey`).
6. **PKCS#8 `version`.** v1 (0) or v2 (1) per RFC 5958. With v2, an embedded `publicKey` MUST equal the
   derived public key, or the key is rejected.
7. **Unsupported encodings** (encrypted PKCS#8, expanded keys, raw keys without the `--raw` flag)
   produce a specific error. They are never silently converted.

## 4. Export rules

1. Public keys: SPKI DER, or PEM `PUBLIC KEY`.
2. Private keys: PKCS#8 v1 seed-only DER, or PEM `PRIVATE KEY`, only through the explicit
   `ExportPrivateKey` operation. In the default policy that operation is authorized for ML-KEM and
   ML-DSA (key persistence needs it). Export is a deliberate API call (`export_private_key_seed`). No
   `Serialize` impl exists.
3. Canonical output is deterministic: the same key always produces the same DER bytes.

## 5. Interoperability expectations

The canonical cross-check is with OpenSSL ≥ 3.5 as an external tool:

- `openssl pkey -in nk.pem -pubout` must reproduce NoKitty's SPKI;
- `openssl genpkey -algorithm ML-KEM-768 -provparam ml-kem.output_formats=seed-only` output must
  import into NoKitty.

Agent 02 records actual results. Until they are recorded, interoperability is **unverified**.

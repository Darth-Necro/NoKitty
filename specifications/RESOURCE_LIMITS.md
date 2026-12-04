# Resource Limits for Untrusted Input

Status: PROPOSED (pending owner acceptance). Executable form: `reference-models/nokitty-refmodel/src/sizes.rs`, `aead_limits.rs`, `oid.rs`, `kdf_info.rs`.

Every limit below is derived from a standard or from a stated architectural decision. Limits are
checked **before** any allocation that depends on the input and before any provider call [NK-INV-011].

## 1. Exact-length objects (standard-derived)

| Object | Accepted length (bytes) | Source |
|---|---|---|
| ML-KEM-512 / 768 / 1024 `ek` | 800 / 1184 / 1568 exactly | FIPS 203 Table 3; formula `384k+32` checked in `sizes.rs` |
| ML-KEM `ct` | 768 / 1088 / 1568 exactly | FIPS 203 Table 3; `32(du·k+dv)` |
| ML-KEM `dk` (expanded) | Not accepted at any NoKitty boundary | Seed-only policy (`KEY_FORMATS.md`) |
| ML-KEM seed | 64 exactly | FIPS 203 (d‖z) |
| ML-DSA-44 / 65 / 87 `pk` | 1312 / 1952 / 2592 exactly | FIPS 204 Table 2; `32+320k` |
| ML-DSA signature | 2420 / 3309 / 4627 exactly | FIPS 204 Table 2; formula checked |
| ML-DSA seed | 32 exactly | FIPS 204 ξ |
| ML-DSA context | 0..=255 (empty only through the explicit interop constructor) | FIPS 204 Alg. 2/3 |
| SLH-DSA (v0.2) signatures | 7856 … 49856 exactly per set | FIPS 205 Table 2; formula checked |
| AES-256 key | 32 | FIPS 197 |
| GCM nonce / tag | 12 / 16 | SP 800-38D (NoKitty fixes the 96-bit IV and the 128-bit tag) |
| HKDF output | 1..=255·HashLen (8160 / 12240 / 16320) | RFC 5869 §2.3 |

The largest fixed-size asymmetric object registered is 49 856 bytes
(`sizes::MAX_ASYMMETRIC_OBJECT`, verified by test).

## 2. Variable-length inputs (architectural limits, v0.1)

| Input | Limit | Rationale |
|---|---|---|
| AEAD one-shot plaintext / ciphertext | 64 MiB (67 108 864) | One-shot means the whole buffer is held in memory twice (input and output). 64 MiB is far below SP 800-38D's 2^36−32 bytes. Larger data needs a streaming construction, which is deferred (`AUTHENTICATED_ENCRYPTION.md` §7). |
| AEAD associated data | 64 KiB | AAD is metadata. Bounded to prevent amplification. |
| ML-DSA message (one-shot) | 64 MiB | CVE-2025-15469 showed silent truncation at 16 MiB in an OpenSSL *app*. NoKitty instead enforces an explicit limit and **errors** above it (`ResourceLimitExceeded`). It never truncates. |
| Hash input | Unbounded (streaming) | Hashing processes data incrementally with constant memory |
| SHAKE output | 64 KiB | No v0.1 use needs more |
| HKDF `info` (canonical encoding) | 1024 bytes total; context 512 | `KEY_DERIVATION.md` §5 |
| PEM file | 128 KiB | Above any registered key encoding |
| DER structure (SPKI / PKCS#8) | 64 KiB total, nesting depth ≤ 4, short- or long-form lengths ≤ 2 length octets | The largest v0.1 SPKI is 2592 + 22 bytes |
| DER OID content | 32 bytes, arcs ≤ 9 base-128 octets | `oid.rs` |
| CLI input file | Same as the corresponding API limit. The size is checked through `metadata()` before reading, and the read itself is bounded with `take(limit + 1)`, which defeats TOCTOU growth. | — |

## 3. Computational limits

1. **Verification cost.** ML-DSA verification is bounded per call (no rejection loop on verify).
   NoKitty imposes no rate limit. Rate limiting belongs to the embedding application, which can see
   request origins.
2. **Signing.** ML-DSA signing has a rejection loop whose expected iteration count is about 4.25 / 5.1 /
   3.85 for the 44 / 65 / 87 sets (FIPS 204 Table 1 repetition estimate). The FIPS-defined
   implementation bound is internal to the provider. NoKitty does not interrupt it.
3. **Unsupported-algorithm requests** are rejected at identifier parsing or policy evaluation in
   O(registry size). They never reach a provider.
4. **Integer arithmetic.** Length computations use checked arithmetic (`checked_add`, `try_from`).
   An overflow is `ResourceLimitExceeded`.

## 4. Change control

A limit may be raised only through an ADR that states the memory and CPU bound at the new value
and the tests at the boundary. Limits that come from standards are never relaxed.

# ADR-0106: Key representation and encodings

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner; Agent 02

## Context

ML-KEM and ML-DSA private keys can be represented as seeds (64 and 32 bytes), as expanded keys, or as both.
RFC 9881 and RFC 9935 (method S, re-verification H-9) define SPKI and PKCS#8 encodings with a private-key
CHOICE. Agent 02 finding F5: an expanded-key import into OpenSSL loses the seed, so `seed_into` fails
afterwards. The `openssl` crate documentation states the same (`seed_into` doc comment). liboqs cannot
import an ML-DSA seed.

## Decision

1. Public keys: SubjectPublicKeyInfo DER (PEM per RFC 7468), with the algorithm OID exact and parameters absent.
2. Private keys: PKCS#8 (RFC 5958) **seed-only** form. Expanded and `both` forms are rejected on import
   and never produced.
3. Raw encodings are available only through explicitly named functions, for interoperability testing.
4. NoKitty parses DER itself (strict). The provider receives only the validated seed or public-key
   bytes.
5. The C-2 discrepancy check: Agent 02 cross-checks the CHOICE tags against OpenSSL seed-only output and
   reports any difference.

## Alternatives considered

1. **Expanded-only.** Rejected: 2400–4896 bytes of secret material instead of 32–64; loses re-derivability;
   larger secret surface.
2. **Both (seed and expanded).** Rejected: redundant secret material; consistency check required on every
   import; the RFCs allow it, but it adds a mismatch attack surface.
3. **A proprietary format.** Rejected: no interoperability; violates the no-improvised-format rule.
4. **Raw seeds in files.** Rejected: no algorithm binding (the OID is what binds a seed to a parameter set).

## Rationale

Seed-only is the minimal secret representation. It binds the algorithm through its OID and is interoperable with OpenSSL.

## Security implications

NK-INV-008, NK-INV-010; smaller secret surface; strict parsing removes parser-differential risk.

## Compatibility implications

Interoperable with RFC 9881/9935 tooling that supports the seed CHOICE. Keys from tools that emit only expanded keys cannot be imported (stated limitation).

## Licensing implications

None identified.

## Verification

N-12, N-13; Level 4 (a) interop with `openssl pkey`/`genpkey`; L6 fuzzing.

## Consequences

NK-FMT-001..006. Liboqs research interop uses raw expanded keys through research-only paths.

## Reconsideration conditions

If a significant interoperability partner cannot produce seed-only keys and the owner requires import of expanded keys (would need an ADR with a consistency check).

## Review requirements

Owner acceptance; C-2 result from Agent 02.

# ADR-0101: Operational provider strategy and Rust binding

- **Status:** Accepted with amendment A1 (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner; Agent 02 (implementation feasibility)

## Context

NoKitty must not implement cryptographic primitives (mission). It needs an operational provider for
ML-KEM, ML-DSA, AES-256-GCM, SHA-2/SHA-3 and HKDF. Facts:

- OpenSSL provides all of these from 3.5 (Agent 02 executed 187 probes on 3.5.10 and 4.1.1 with
  identical outcomes, `docs/development/PROVIDER_IMPLEMENTATION_FINDINGS.md` §2).
- 3.5 is the LTS line (EOL 2030-04-08, per endoflife.date data; official page unreachable).
- The `openssl` crate 0.10.82 exposes ML-KEM/ML-DSA key types, seed import with a library context and
  property query (`PKey::private_key_from_seed`), seed export (`seed_into`) and `set_context_string`, all
  `cfg(ossl350)`. It exposes no safe encapsulate/decapsulate. Verified by reading the crate source
  in this session (`src/pkey.rs`, `src/pkey_ctx.rs`).
- `openssl-sys` 0.9.118 declares `EVP_PKEY_encapsulate*`/`decapsulate*` but not
  `EVP_PKEY_CTX_new_from_pkey` (Agent 02; confirmed by source grep).
- liboqs carries an upstream production disclaimer (README).

## Decision

1. The single operational provider for v0.1 is **OpenSSL**, runtime versions [3.5.0, 3.6.0) ∪ [4.0.0, 4.2.0).
2. The binding is the **`openssl` crate** (exact pin, ≥ 0.10.79; 0.10.82 verified) plus `openssl-sys`
   0.9.118, plus a **minimal owned FFI module** (`nokitty-openssl/src/ffi/`) for:
   - `EVP_PKEY_encapsulate_init`, `EVP_PKEY_encapsulate`, `EVP_PKEY_decapsulate_init`,
     `EVP_PKEY_decapsulate`;
   - `EVP_PKEY_CTX_new_from_pkey` (library-context-aware context creation);
   - any further library-context fetch helper that C-6 shows to be missing.
3. `unsafe` is permitted only in `src/ffi/` of `nokitty-openssl` and `nokitty-oqs`, under
   `FFI_SECURITY.md`. Every other crate forbids it.
4. A private `OSSL_LIB_CTX` with property query `provider=default` (`PROVIDER_CONTRACT.md` §4).

## Alternatives considered

1. **Hand-written FFI for everything (no `openssl` crate).** Rejected: it multiplies the `unsafe` surface
   (Agent 02's probe has 49 `unsafe` blocks in `ossl.rs` alone) for functionality the crate already
   wraps safely.
2. **`openssl` crate only, waiting for safe KEM APIs.** Rejected: there is no safe encapsulate/decapsulate in
   0.10.82, and v0.1 would be blocked on an upstream release.
3. **A pure-Rust implementation (RustCrypto `ml-kem`/`ml-dsa`) or aws-lc-rs.** Rejected for operational use:
   no published independent audit of the RustCrypto PQ crates was found in this session. aws-lc-rs would be a second
   cryptographic implementation with its own lineage and build requirements. Both remain research
   options.
4. **liboqs as the operational provider.** Rejected: upstream production disclaimer; RNG failure calls `exit`
   (F2); missing length validation (F1, F3).

## Rationale

OpenSSL is the most widely deployed implementation of the required standards. It has an LTS line, and
executed evidence shows full coverage. Using the maintained safe crate for everything it covers, and
owned FFI for only four or five functions, minimizes the code in which memory safety depends on manual
reasoning.

## Security implications

Positive: a small, inventoried `unsafe` surface; version gating; protection against provider
substitution through the private library context. Negative: correctness and side-channel behavior are
inherited (assumption A3, residual risk R-3). Supply-chain risk is concentrated in OpenSSL (H-3).

## Compatibility implications

Requires OpenSSL ≥ 3.5 at runtime. Common distributions that ship 3.0 (Agent 02 observed 3.0.13 on Ubuntu
24.04) are rejected, so users need the pinned build or a distribution with 3.5+. No Windows/macOS
evidence yet (R-6).

## Licensing implications

OpenSSL Apache-2.0; `openssl` Apache-2.0; `openssl-sys` MIT. All compatible with Apache-2.0. Attribution via H-14.

## Verification

Levels 3–5 for every S6–S8 algorithm; `UNSAFE_INVENTORY.md`; H-2, H-3; N-10 (version rejection).

## Consequences

Requirement IDs NK-CRYPTO-050..058, NK-ARCH-002, 003. Follow-up: C-6 FFI list from Agent 02; H-3 build.

## Reconsideration conditions

- The `openssl` crate gains safe KEM APIs: remove the owned FFI.
- A serious OpenSSL defect affecting ML-KEM/ML-DSA without a timely fix.
- The owner requires a FIPS-validated module (evaluate the FIPS provider; no claim transfers automatically).
- An audited pure-Rust implementation becomes available.

## Review requirements

Owner acceptance. Agent 02 confirms C-6 (FFI list) before implementation of the FFI module.

## Amendment A1 (implementation divergence; accepted by the owner, 2026-12-04, option (a))

**Owner decision (2026-12-04): option (a).** Decision 2 is amended. The operational binding is
`openssl-sys =0.9.118` plus the owned FFI module `crates/nokitty-openssl/src/ffi/mod.rs`. The larger
`unsafe` surface is accepted on the strength of `docs/security/FFI_REVIEW.md`. Where decision 2 above
names the `openssl` crate, this amendment governs.

Recorded by Agent 03 on 2026-12-04 at head `6c256a9`. The text below is the record put to the owner.

- **Binding as implemented:** `nokitty-openssl` depends on `openssl-sys =0.9.118` only.
  - `Cargo.lock` contains no `openssl` crate.
  - Every OpenSSL call goes through the owned module `crates/nokitty-openssl/src/ffi/mod.rs`.
  - `docs/development/PROVIDER_CRATES.md` §5.1 states that the `openssl` crate is "not needed".
- **Conflict with this ADR:** this is alternative 1 above ("hand-written FFI for everything"), which the
  decision rejected because it enlarges the `unsafe` surface.
- **Evidence available:** `docs/security/FFI_REVIEW.md`. Its O-14 review found that the declared externs
  match the 3.5.10 headers. §6 gives the `Send`/`Sync` evidence. For `Pkey`, that evidence is the general
  rule in `openssl-threads(7)` plus concurrency tests; no ThreadSanitizer run was made.
- **Options for the owner:**
  - (a) Amend decision 2 to the owned-FFI binding, accepting the larger `unsafe` surface on the strength of
    the FFI review.
  - (b) Require the `openssl` crate for key types, seeds, AES-GCM, digests and HKDF, keeping owned FFI only
    for encapsulate and decapsulate, as decided above.

  Option (b) is a provider-lane change. Neither option changes the provider contract or the facade.

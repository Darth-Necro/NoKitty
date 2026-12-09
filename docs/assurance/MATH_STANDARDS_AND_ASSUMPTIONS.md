# Mathematical Standards and Assumptions Register

| Field | Value |
|---|---|
| Requirements | NK-MATH-003, supports NK-MATH-013 |
| Status | PROPOSED. Extends, and does not replace, [STANDARDS_REGISTER.md](../architecture/STANDARDS_REGISTER.md) (Agent 03). |
| Date | 2026-12-09 |

Specification conformance, formal verification and regulatory validation are three different things.
Conforming to a published test vector is not verification of an implementation against the full standard, and
neither is FIPS 140-3 validation. NoKitty claims none of the three beyond what [ACCEPTANCE.md](../../ACCEPTANCE.md) records.

**Verification codes.** P: primary source read in this session. S: web search results quoting or linking the
primary source; the primary page itself was not read. K: model knowledge, not verified in this session: must
be checked before reliance. E: a computation executed in this session (command given). The primary NIST site
(`csrc.nist.gov`) was not reachable by direct fetch from this environment (connection refused by the egress
proxy), so no document below is coded P.

## 1. Documents

| Document | Date / revision | Errata and status | Source | Sections used | NoKitty functionality | Verification of NoKitty against it | Known limitations | Code |
|---|---|---|---|---|---|---|---|---|
| FIPS 203, ML-KEM | Published 2024-08-13; effective 2024-08-14 | Page carries a planning note (2025-11-17): an issue will be corrected in a future revision; see the "Errata (potential updates)" spreadsheet. **Spreadsheet not read: open.** | https://csrc.nist.gov/pubs/fips/203/final | §2.3 (rounding), §2.4 (q), §4.2.1 (Compress/Decompress), §4.3 (zeta=17), §7.2 (ek checks), Table 2/3 (sizes) | `nokitty-core::fips203`, `sizes`; provider ML-KEM via OpenSSL | ACVP keyGen/encap/ekCheck subsets and KATs (ACCEPTANCE.md); Kani K03 (modulus check, ML-KEM-512); `nokitty-mathref` Compress/Decompress and Z_q facts, Lean proofs of the same arithmetic | Test vectors are a subset. The abstract proofs do not cover the provider. | S |
| FIPS 204, ML-DSA | Published 2024-08-13 | Not checked for errata in this session | https://csrc.nist.gov/pubs/fips/204/final | §2.3 (`mod±`), §7.4 Algs. 35-36 (Power2Round, Decompose), Table 1 | Provider ML-DSA via OpenSSL; `nokitty-mathref::rounding` is a research model only | `nokitty-mathref` rounding tables against `dilithium-py` and an exact-arithmetic oracle; ACVP keyGen/sigVer subsets | Decompose/Power2Round are not used by any NoKitty code path; they are verification-side models of the standard's arithmetic. | K |
| FIPS 197, AES | 2001; Update 1 in 2023 | Not checked | https://csrc.nist.gov/pubs/fips/197/final | block cipher | AES-256 inside AES-GCM | Provider | None specific here | K |
| SP 800-38D, GCM | 2007-11 | Not checked | https://csrc.nist.gov/pubs/sp/800/38/d/final | §5.2.1.1 (max plaintext `2^39 - 256` bits), §8.2.2 and §8.3 (random 96-bit IV: at most `2^32` invocations per key, collision probability criterion) | `aead_limits` (constants, `InvocationBudget`) | `nokitty-mathref::probability` derives both limits from their criteria; `math_differential.rs` checks the production constants equal the derived values; Lean theorem `gcm_iv_limit_exact` | The `2^32` figure is the standard's; the "pair bound `<= 2^-33`" form is the derivation recorded here (plan §6). No state survives process restart. | K |
| SP 800-227, KEMs | Draft 2025-01-07; final 2025-09-18 | Final | https://csrc.nist.gov/pubs/sp/800/227/final | Not reviewed for this register | KEM-KDF-AEAD path | Not assessed | **Open:** reconcile with `KEY_ESTABLISHMENT.md` (deferred, Agent 03) | S |
| SP 800-57 Pt. 1 (key management), SP 800-90A/B/C (randomness) | Rev. 5 (2020); 90-series as published | Not checked | https://csrc.nist.gov/ | key lifecycle, DRBG | `key_lifecycle`; provider DRBG | Not re-derived | Randomness is delegated to the provider. | K |
| RFC 5958 (PKCS#8), RFC 5280 (SPKI), RFC 7468 (PEM), X.690 (DER) | published | Not checked | https://www.rfc-editor.org/ , ITU-T X.690 | OID §8.19, minimal lengths §10 | `oid`, `key_formats`, `pem` | Unit, property, ACVP, fuzz (PR #16), Kani K05 (OID decode canonicity, bounded) | Kani bound: 6 input bytes | K |
| OpenSSL provider documentation (3.5 / 4.x) | per version | Not read | https://docs.openssl.org/ was unreachable (HTTP 403) per PROJECT_STATUS B-3 | provider API | `nokitty-openssl` | Pinned-version tests (ACCEPTANCE.md) | Unchanged known blocker B-3 | U |
| NIST ACVP vectors | per file provenance | per file | `crates/nokitty/tests/vectors/*.provenance.toml` | | ACVP tests | `tools/extract_vectors.py` reproduces committed files | Subsets; no ML-DSA sigGen (needs a test-only hook that is owner-gated) | G |

Not claimed: FIPS 140-3 validation, CAVP certification, independent peer review.

## 2. Mathematical facts established by execution

| ID | Fact | Command / evidence | Code |
|---|---|---|---|
| F1 | 3329 and 8380417 are prime; 8380417 = 2^23 - 2^13 + 1 | `cargo test -p` in `reference-models/nokitty-mathref` (`moduli_are_the_standardised_primes_and_have_the_stated_forms`); also Python trial division in `tools/gen_fixtures.py` | E |
| F2 | q-1 = 2^8 * 13 for ML-KEM; 8380416 = 2^13 * 3 * 11 * 31 for ML-DSA | `fixtures/zq_facts.txt`; Lean `q_pred_factorization` | E |
| F3 | zeta=17 has order 256 in Z_3329; zeta=1753 has order 512 in Z_8380417 | Rust `structural_facts_match_the_independent_oracle`; Lean `zeta_pow_128`, `zeta_pow_256` | E |
| F4 | No element of Z_3329 has order 512, so ML-KEM's NTT is necessarily incomplete | Rust exhaustive test; Lean `no_unit_of_order_512` | E |
| F5 | `Decompress_d(Compress_d(x))` is within `round(q/2^(d+1))` of `x`, and the bound is attained, for d in {1,4,5,10,11} in Lean (Rust tests cover every d in 1..=11); "bound attained" is checked in Rust and the fixtures, not in Lean | Rust `roundtrip_error_never_exceeds_the_standards_bound`; Lean `roundtrip_error_bound_{1,4,5,10,11}` | E |
| F6 | `Compress_d(Decompress_d(y)) = y` for all y in Z_{2^d}, d in {1,4,5,10,11} in Lean (Rust: d in 1..=11) | Rust and Lean (as F5) | E |
| F7 | The SP 800-38D random-IV limit 2^32 is the largest q with `q(q-1)/2^97 <= 2^-33` (a criterion chosen to be consistent with the standard's limit, which the standard fixes by decree; the standard's own criterion is collision probability at most 2^-32, so this is a consistency check, not a derivation); the plaintext limit is `16 (2^32 - 2) = 2^36 - 32` bytes | Rust `gcm_limits_are_derived_from_their_criteria`; Lean `gcm_iv_limit_exact`, `gcm_max_plaintext_bytes` | E |
| F8 | The 12-bit packing of FIPS 203 Alg. 5 is a bijection between 3-byte strings and pairs of 12-bit values | Lean `packing_injective`, `packing_surjective` | E |

F1-F8 hold for the mathematical definitions as transcribed in the models. The transcription is checked
against the independent oracle and, for Compress/Decompress and Decompose/Power2Round, against `kyber-py` 1.2.0 and `dilithium-py` 1.5.1.

## 3. Assumptions that cannot presently be proven

| ID | Assumption | Why it cannot be proven here | Where it enters |
|---|---|---|---|
| A-M1 | Module-LWE and Module-SIS are hard (classically and quantumly) at the standardized parameters | Open problems of complexity theory; only cryptanalytic evidence exists | ML-KEM, ML-DSA security (R2, R3) |
| A-M2 | The ROM/QROM is an adequate model of SHA-3/SHAKE use in the schemes | Idealization | R1, R3 |
| A-M3 | IVs are independent and uniform | Depends on the provider DRBG and process state (forks, VM clones) | `probability` bounds; `InvocationBudget` |
| A-M4 | The provider implements the standards correctly and in constant time | Not verified by NoKitty; KAT/ACVP agree on subsets only | everything operational |
| A-M5 | The abstract Lean/Rust-model definitions equal the standard's text | Transcription by a human/agent; mitigated by independent oracle, third-party implementations and review | F5, F6 |
| A-M6 | The union bound is the right model for aggregate risk | It is an upper bound, loose by a factor that grows with q; exact only to first order | `probability` |

## 4. Proof scope (abstract model versus implementation)

- Lean theorems (`formal/lean`) are statements about natural-number arithmetic and the definitions in the
  `.lean` files. They are **not** statements about Rust functions.
- Kani harnesses (`verification/nokitty-kani`) are statements about the compiled Rust of `nokitty-core`, for all
  inputs within the stated bounds, under Kani's model of Rust semantics.
- Differential and exhaustive tests link the two where neither applies.
- Trusted base of the Lean results: the Lean 4.20.0 kernel and the correctness of `decide +kernel`'s use of it.
  `native_decide` (which trusts the compiler) is forbidden by `scripts/math-verify.sh`. Trusted base of the Kani
  results: Kani 0.68.0, CBMC 6.11.0, and the nightly Rust toolchain bundled with Kani.

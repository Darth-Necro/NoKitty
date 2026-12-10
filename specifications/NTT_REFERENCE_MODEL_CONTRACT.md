# NTT reference model contract (research only)

| Field | Value |
|---|---|
| Status | **PROPOSED.** Scope approved by the owner on 2026-12-10 (reply "5 a b": ML-KEM and ML-DSA models). The directive (Part 9) also requires Agent 03 to approve the mathematical contract; **that review has not happened.** Nothing here is accepted by an independent reviewer. |
| Requirement | NK-MATH-004 / NK-MATH-005 (extension) |
| Implementation | `reference-models/nokitty-mathref/src/ntt.rs` |
| Tests | `reference-models/nokitty-mathref/tests/ntt.rs`; fixtures `fixtures/ntt_*.txt`, `fixtures/appendix_*.txt` |
| Tools | `tools/gen_fixtures.py`, `tools/extract_appendix_tables.py`, `tools/mutation_check.py` |

## 1. Purpose and non-purpose

The model is an independent, readable transcription of the standards' NTT algorithms, used to check
(a) that the printed zeta tables and normalisation constants are what the stated roots of unity produce,
(b) that the printed butterfly algorithms compute the algebraic definition of the transform, and
(c) that NTT-domain multiplication equals multiplication in `Z_q[X]/(X^256 + 1)`.

It is **not** a cryptographic implementation and is **not** a candidate replacement for the operational provider.
It samples nothing, hashes nothing, encodes no keys, makes no constant-time claim, and has no production
caller. The product workspace does not list it, and `scripts/check-math-isolation.sh` enforces that no
product manifest or non-test source refers to it.

## 2. Scope

| | ML-KEM | ML-DSA |
|---|---|---|
| Standard | FIPS 203 §4.3, Algs. 9, 10, 11, 12, Appendix A | FIPS 204 §2.5, §7.5, Algs. 41, 42, 43, Appendix B |
| Ring | `R_q = Z_3329[X]/(X^256 + 1)` | `R_q = Z_8380417[X]/(X^256 + 1)` |
| Root | `ζ = 17`, order 256 | `ζ = 1753`, order 512 |
| Transform | incomplete: `T_q` is 128 residues modulo `X² - γ_i` | complete: 256 evaluations at `ζ^(2·BitRev8(k)+1)` |
| Operations | `ntt`, `ntt_inv`, `base_case_multiply`, `multiply_ntts`, `zeta_bitrev7`, `gamma` | `ntt`, `ntt_inv`, `pointwise_multiply`, `zetas` |

The two schemes share no code and no parameter. Out of scope: sampling (`SampleNTT`, `SampleInBall`),
compression, byte encoding, the Montgomery form of FIPS 204 Appendix A (the model uses plain residues),
`UseHint`, and any operation on vectors or matrices of polynomials.

## 3. Domain, range and errors

- Input: `[u32; 256]` with every entry a canonical residue `0 <= x < q` for the scheme's own `q`.
- Output: `[u32; 256]`, entries canonical.
- A non-canonical entry returns `NttError::NonCanonical { index, value }` for the **first** offending index. It is
  never reduced silently. A value valid for one scheme but not the other (for example 4000) is refused by
  ML-KEM and accepted by ML-DSA.
- Table index outside `0..128` (ML-KEM) or `0..256` (ML-DSA) returns `NttError::IndexOutOfRange`.
- No panics on any input in the stated domain; arithmetic uses checked operands in `zq` and 64-bit
  intermediates only.

## 4. Postconditions (what the tests check)

For all `f, g` in the domain:

1. `ntt_inv(ntt(f)) = f` and `ntt(ntt_inv(x)) = x` (bijection on `R_q` and `T_q`).
2. `ntt(f)` equals the **direct evaluation** of `f` (reduction modulo each `X² - γ_i`, or evaluation at
   each `ζ^(2·BitRev8(k)+1)`), computed by a different program (`tools/gen_fixtures.py`) by a different
   algorithm (quadratic-time summation, not butterflies).
3. `ntt` is linear.
4. `ntt_inv(multiply(ntt f, ntt g)) = f · g` in `Z_q[X]/(X^256+1)` (schoolbook convolution oracle), and `X · X^255 = -1`.
5. The values the model computes for `ζ^BitRev7(i)`, `ζ^(2·BitRev7(i)+1)` and `ζ^BitRev8(m)` equal the
   tables **printed in the standards** (Appendix A of FIPS 203, Appendix B of FIPS 204; extracted from
   the NIST PDFs whose SHA-256 are recorded in the fixture headers).
6. The printed normalisation constants are inverses: `128 · 3303 ≡ 1 (mod 3329)`, `256 · 8347681 ≡ 1 (mod 8380417)`.
7. `3329 - 1` is not divisible by 512 and no element of `Z_3329` has order 512 (so a complete transform
   is impossible for ML-KEM), while `8380417 - 1` is divisible by 512 and `1753` has order 512.

## 5. What the evidence does and does not show

- Passing checks 1 to 7 shows that the transcription is consistent with the algebraic definition and with the
  printed tables. It does **not** show that any production provider is correct, and it does not establish
  FIPS 203/204 conformance of anything NoKitty ships.
- The expected vectors were produced by the same author as the model; independence comes from a different
  language, a different algorithm, the standards' own printed tables and two third-party implementations
  (`kyber-py` 1.2.0, `dilithium-py` 1.5.1), not from a different person.
- ACVP and known-answer tests exercise the provider, not this model.
- FIPS 204's errata spreadsheet (read 2026-12-10) lists a typographical error in the NTT equations
  (the polynomial is written as being evaluated twice); the model follows the corrected reading
  `ζ_j = ζ^(2·BitRev8(j)+1)`. Appendix A (Montgomery) is scheduled for rewriting and is not modelled.

## 6. Sensitivity

`tools/mutation_check.py` applies 12 single-point defects to `ntt.rs` (wrong constants, a missing negation,
a wrong zeta index, an accepted out-of-range coefficient, an early-terminating layer, and others). The tests
must fail on each; all 12 are killed (26 of 26 with the existing mutants).

## 7. Open items for Agent 03

- Confirm that this scope and the postconditions in section 4 are the contract.
- Decide whether a later work package should model vectors and matrices over `T_q`, the Montgomery form, or
  the `Sample*` functions (each would be a separate contract).
- Independent review of the model and its oracle.

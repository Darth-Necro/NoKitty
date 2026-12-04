# Mathematical Security Model

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Purpose | Fix the security notions NoKitty relies on, the composition argument for the KEM → KDF → AEAD path, and the formal models of policy evaluation, downgrade ordering and key lifecycle that the reference model executes. |

**Proof status.** Results attributed to the literature are cited, not re-proved. Statements marked
*Lemma* are proved here. They concern NoKitty's own decision logic, are elementary, and are also
checked exhaustively or by property tests in `reference-models/nokitty-refmodel`. NoKitty makes no new
cryptographic security claim. In particular, nothing here proves that the OpenSSL implementation
realizes the ideal schemes (assumption A3, `THREAT_MODEL.md` §4).

## 1. Notation

- λ: security parameter. `negl(λ)`: a negligible function.
- 𝒜: a probabilistic polynomial-time adversary, classical or quantum as stated.
- `Adv^X_Π(𝒜)`: advantage of 𝒜 in experiment X against scheme Π.
- `{0,1}^n`: n-bit strings. `x ←$ S`: uniform sampling. `‖`: concatenation.
- q = 3329: the ML-KEM modulus. For ML-DSA, q = 8 380 417.

## 2. NIST security categories

NoKitty uses the five categories from NIST's PQC call for proposals (2016), reused in FIPS 203 §8 and
FIPS 204 §4:

| Category | Reference problem (at least as hard as) |
|---|---|
| 1 | Key search on a 128-bit block cipher (AES-128) |
| 2 | Collision search on a 256-bit hash (SHA-256) |
| 3 | Key search on AES-192 |
| 4 | Collision search on SHA-384 |
| 5 | Key search on AES-256 |

| Algorithm | Category | Source |
|---|---|---|
| ML-KEM-512 / 768 / 1024 | 1 / 3 / 5 | FIPS 203 §8 |
| ML-DSA-44 / 65 / 87 | 2 / 3 / 5 | FIPS 204 §4 |
| SLH-DSA-*-128 / 192 / 256 | 1 / 3 / 5 | FIPS 205 §11 |

Categories are an *ordinal* comparison against reference problems. They are not bit-security
estimates, and they are compared only within NoKitty's policy as an integer floor (`min_category`, gate G4).
Symmetric and hash primitives have no category in the registry (`security_category() = None`) and are
governed by classification only. This is a deliberate simplification. AES-256 and SHA-384/512 meet
category 5 by definition, but SHA-256 as a *preimage* primitive is not the same reference problem as
SHA-256 *collision* search.

## 3. Cryptographic primitives and the notions relied upon

### 3.1 KEM: IND-CCA2

A KEM is Π = (KeyGen, Encaps, Decaps).

**Experiment IND-CCA2.**

1. (ek, dk) ← KeyGen.
2. (c*, K₀) ← Encaps(ek); K₁ ←$ {0,1}^256; b ←$ {0,1}.
3. b′ ← 𝒜^{Decaps(dk,·) except c*}(ek, c*, K_b).

`Adv = |Pr[b′ = b] − 1/2|`.

ML-KEM is constructed by applying a Fujisaki–Okamoto-type transform with **implicit rejection** to the
IND-CPA scheme K-PKE (FIPS 203 Algs. 16–18). On re-encryption mismatch, Decaps returns J(z‖c), not ⊥.
Modular analyses of this transform give IND-CCA2 security from IND-CPA plus correctness, in the ROM
(Hofheinz, Hövelmanns, Kiltz, TCC 2017) and in the QROM with looser bounds (e.g. Jiang, Zhang, Chen,
Wang, Ma, CRYPTO 2018; Bindel, Hamburg, Hövelmanns, Hülsing, Persichetti, TCC 2019). IND-CPA security
of K-PKE reduces to decision Module-LWE.

**Correctness term.** The decryption-failure probability δ enters the CCA bound additively. FIPS 203 §8 lists
δ ≈ 2^-138.8, 2^-164.8 and 2^-174.8 for ML-KEM-512, -768 and -1024.

**NoKitty obligations derived from the model.**

1. *No explicit rejection.* An error signal on a re-encryption mismatch would give the adversary
   a decapsulation oracle. That oracle is excluded only because the implicit-rejection key is
   pseudorandom. NoKitty MUST pass through the provider's implicit-rejection output unchanged
   (NK-INV-018 applies to *errors*; a mismatch is not an error).
2. *Input validation is part of the model.* The proofs assume ek is a valid encoding. FIPS 203 §7.2
   makes the modulus check mandatory. NoKitty performs it itself (NK-INV-010).
3. *K is not bound to c.* K = G(m ‖ H(ek)) (FIPS 203 Alg. 17). Protocols that require ciphertext
   binding MUST put c (or H(c)) into the KDF `info`.

### 3.2 Signatures: SUF-CMA

**Experiment SUF-CMA.**

1. (pk, sk) ← KeyGen.
2. (M*, σ*) ← 𝒜^{Sign(sk,·)}(pk).

𝒜 wins if Verify(pk, M*, σ*) = 1 and (M*, σ*) was never an oracle query–answer pair.

ML-DSA is a Fiat–Shamir-with-aborts lattice scheme (Lyubashevsky, ASIACRYPT 2009 and EUROCRYPT 2012).
Its security in the QROM is treated by Kiltz, Lyubashevsky and Schaffner (EUROCRYPT 2018), under
Module-LWE and a variant of Module-SIS. FIPS 204 states strong unforgeability as the design goal.

**Domain separation.** FIPS 204 pure mode signs M′ = 0x00 ‖ |ctx| ‖ ctx ‖ M (Alg. 2). For two distinct
contexts, the encodings M′ are disjoint for all messages, because the encoding is prefix-free in (|ctx|, ctx). Therefore
a valid signature under (ctx₁, M) is a valid signature under (ctx₂, M′′) only if 𝒜 forged on a new
M′. This is the formal basis of NK-INV-008's mandatory context. Pre-hash mode uses the domain byte
0x01 and an OID, so pure and pre-hash signatures never collide.

**Hedging.** Hedged signing derives the per-signature randomness ρ″ from (K, rnd, μ) (FIPS 204 Alg. 7).
If the DRBG fails, signing degrades to deterministic ML-DSA, which is still secure under the
model. Fresh `rnd` adds resistance to fault and side-channel attacks that need repeated identical
computations. This is an implementation-security argument, not a black-box one.

### 3.3 Key derivation: HKDF as extractor and PRF

HKDF = Expand(Extract(salt, IKM), info, L) (RFC 5869). Krawczyk (CRYPTO 2010) proves:

- Extract is a computational randomness extractor (for HMAC modeled appropriately);
- Expand is a variable-output-length PRF keyed by PRK.

In NoKitty the IKM is a KEM shared secret K ∈ {0,1}^256, which is (under IND-CCA2) indistinguishable
from uniform. Extract is therefore not needed for entropy concentration. It is kept for uniformity and
because it costs one HMAC.

**Lemma 1 (injectivity of `info`).** Let

```
enc(F) = "NOKITTY-KDF" ‖ 0x01 ‖ u16(|p|) ‖ p ‖ u16(|A|) ‖ A ‖ u16(v) ‖ u16(L) ‖ u16(|c|) ‖ c
```

for F = (p, (a₁,…,a_m), v, L, c), where:

- p is the purpose, from the alphabet [a-z0-9.-], 1..=64 bytes;
- A = id(a₁) ‖ "," ‖ … ‖ "," ‖ id(a_m) joins the canonical identifiers;
- v and L are 16-bit integers;
- c is the context, 0..=512 bytes.

(`specifications/KEY_DERIVATION.md`, `kdf_info.rs`.) Then enc is injective on its domain.

*Proof.* The prefix is constant. A parser reads:

1. |p| and then p;
2. |A| and then A, which splits uniquely at ',' because no canonical identifier contains ','
   (`ids::tests::canonical_ids_are_unique_and_roundtrip` checks the identifier set), and each piece
   maps back to one algorithm because identifiers are unique;
3. v and L (fixed width);
4. |c| and then c.

Every step is deterministic, so enc has a left inverse and is injective. ∎

Consequence: distinct derivation purposes (distinct field lists) query the PRF at distinct points.
Derived keys are then jointly pseudorandom, which is the formal basis of key separation (T-23).
Property test: `kdf_info::tests::injective_over_adversarial_corpus`.

### 3.4 AEAD: AES-256-GCM

Nonce-respecting AEAD security (Rogaway, CCS 2002) combines:

- IND-CPA privacy;
- INT-CTXT integrity.

GCM's analysis: McGrew and Viega (INDOCRYPT 2004), corrected by Iwata, Ohashi and Minematsu (CRYPTO
2012), whose corrections matter chiefly for nonces other than 96 bits. NoKitty uses 96-bit nonces only.
Multi-user analysis: Bellare and Tackmann (CRYPTO 2016).

**Nonce collisions (random nonces).** For q seals under one key with uniform 96-bit nonces,
`Pr[collision] ≤ q(q−1)/2^97`. At the enforced limit q = 2^32 this is < 2^-33. A collision is
catastrophic for GCM: it reveals the XOR of plaintexts and permits recovery of the authentication
key H (Joux 2006). The SP 800-38D §8.3 bound (total invocations ≤ 2^32 for random IVs) is therefore
enforced exactly (NK-INV-020).

**Tag length.** Forgery probability per attempt is about 2^-t for t-bit tags, degraded by message
length (SP 800-38D Appendix C). NoKitty fixes t = 128 (T-15).

### 3.5 Composition: KEM-DEM (forward reference; no v0.1 format)

Cramer and Shoup (SIAM J. Comput. 33(1), 2003) show:

> IND-CCA2 KEM + one-time AEAD (IND-OT + INT-CTXT) ⇒ IND-CCA2 public-key encryption.

The key passes through a KDF modeled as a PRF. Each KEM-derived key encrypts exactly one message, so
nonce reuse cannot arise *across* messages. This is why a future envelope format
(`specifications/ENCRYPTED_DATA_FORMATS.md`) derives a fresh AEAD key per encapsulation and is free to
use a fixed nonce. v0.1 ships the primitives but not the format.

## 4. Formal model of policy evaluation

### 4.1 Objects

- 𝔄: the finite set of algorithms (`Algorithm::ALL`, 35 elements in registry v0.1.0).
- 𝔒: the operations (14).
- 𝔓: provider descriptors (id, class, version, capabilities).
- cls: 𝔄 → {Approved, ApprovedRestricted, LegacyReadOnly, ResearchOnly, Deprecated, Disabled, Unknown}.
- A policy P = (mode, c_min, Prov, Rules, flag, not_after), where:
  - Rules ⊆ {Allow, Deny} × 𝔄 × 𝒫(𝔒);
  - Prov is an ordered list of (id, class, version ranges).
- A request r = (a, o, p, k, t), where k is an optional key context and t an optional time.

### 4.2 Decision function

δ(P, r) ∈ {Allow(g)} ∪ {Deny(ρ)}. It is defined as the first failing gate among G0 … G7
(`POLICY_ENGINE.md` §5), else Allow(g) with g = (id(P), ver(P), a, o, id(p)).

**Lemma 2 (determinism).** δ is a function of (P, r) only.

*Proof.* Each gate is a predicate on (P, r) and the constant table cls. No gate reads ambient state.
Time enters only through t ∈ r. ∎
Exhaustive check: `nk_arch_004_evaluation_is_deterministic`.

**Lemma 3 (default deny).** If no rule ρ = (Allow, a, O) with o ∈ O exists, then δ(P, r) = Deny.

*Proof.* G5 denies with `NoApplicableRule`. ∎

**Lemma 4 (deny overrides).** If some rule (Deny, a, O) with o ∈ O exists, then δ(P, r) = Deny,
whatever the Allow rules say.

*Proof.* G5 checks Deny rules before Allow rules. ∎ (Validation also rejects such conflicts.)

**Lemma 5 (restriction monotonicity).** Let P′ be P with an Allow rule removed, or a Deny rule added,
or c_min increased, or a provider version range narrowed. Then
Allowed(P′) ⊆ Allowed(P), where Allowed(P) = {r : δ(P, r) = Allow}.

*Proof.* Each gate is a conjunction of conditions. Each listed change strengthens one conjunct and
leaves the others unchanged. ∎

Lemma 5 says that tightening a policy can never authorize a new request. It is the formal basis of the
break-response procedure (`THREAT_MODEL.md` §7).

**Lemma 6 (research separation).** If mode(P) = Operational and P passed validation, then for every r
with cls(a) = ResearchOnly, or class(p) = Research, δ(P, r) = Deny.

*Proof.* Validation rejects operational policies that allow ResearchOnly algorithms or list Research
providers. G2 and G3 deny such requests independently of validation (defense in depth). ∎
Test: `nk_inv_004_research_cannot_enter_operational`.

### 4.3 Grant soundness

**Lemma 7.** In a program where `Grant` has only private fields, no public constructor and no
`Clone`, where the only issuing function is δ, and where every provider method checks
`covers(id(p), a, o)`: every provider execution of (a, o) by p is preceded by δ(P, r) = Allow(g) for
some r with (a, o, p) = (a(r), o(r), p(r)).

*Proof.* Rust's privacy rules (Reference, "Visibility and privacy") prevent constructing `Grant`
outside its defining module. The only path to a value of type `&Grant` is through δ. `covers` checks
the triple. ∎

The proof holds only for code outside `nokitty-core` and without `unsafe`. This is why core is
`forbid(unsafe_code)` and why the policy engine and `Grant` share one crate
(`docs/architecture/CRATE_ARCHITECTURE.md`). The compile-fail doctests check the premise.

## 5. Downgrade order

Let a *suite* s = (s_KEM, s_SIG, s_AEAD), each slot an algorithm of the matching family or ⊥.
Define rank(a) ∈ {0..3} from the classification:

| Classification | rank |
|---|---|
| Approved | 3 |
| ApprovedRestricted | 2 |
| LegacyReadOnly | 1 |
| ResearchOnly | 0 |
| others | ⊥ |

Define cat(a) ∈ {0..5}, with 0 when absent.

**Definition.** s ⪯ t ("t is not weaker than s") iff for every slot i:

- s_i ≠ ⊥ ⇒ t_i ≠ ⊥;
- t_i ≠ ⊥ ⇒ t_i is in family i and cls(t_i) ∈ {Approved, ApprovedRestricted};
- if both are present: rank(t_i) ≥ rank(s_i) and cat(t_i) ≥ cat(s_i).

**Lemma 8.** Restricted to suites with eligible slots, ⪯ is a preorder (reflexive and transitive). It is
not total.

*Proof.* Reflexivity and transitivity hold slot-wise because ≥ on integers is reflexive and transitive,
and presence is preserved transitively. Non-totality: s = (ML-KEM-1024, ⊥, ⊥) and t = (⊥, ML-DSA-87, ⊥) are
incomparable, since each drops a slot the other has. ∎

`check_not_weaker` (`migration.rs`) decides ⪯ and additionally rejects ineligible targets
outright. Downgrades (t ⋡ s) require an explicit authorization (NK-INV-015). Note that ⪯ is
deliberately *not* antisymmetric. ML-KEM-768 and a hypothetical other Approved category-3 KEM are
mutually ⪯. The order expresses "no weaker", not "equal".

## 6. Key lifecycle as a monotone transition system

States S = {Gen, Act, Ring, Red, Rev, Comp, Dest}. Edges E ⊆ S × S
(`key_lifecycle::is_edge`):

| From | To |
|---|---|
| Gen | Act, Comp, Dest |
| Act | Ring, Red, Rev, Comp |
| Ring | Red, Rev, Comp |
| Red | Rev, Comp, Dest |
| Rev | Comp, Dest |
| Comp | Dest |

Define a height function h by:

| State | h |
|---|---|
| Gen | 0 |
| Act | 1 |
| Ring | 2 |
| Red | 3 |
| Rev | 4 |
| Comp | 5 |
| Dest | 6 |

**Lemma 9.** Every edge strictly increases h. Hence:

1. no cycle exists;
2. no state with h ≥ 3 (Retired, Revoked, Compromised, Destroyed) reaches Act or Ring;
3. every path has length ≤ 6.

*Proof.* By inspection of E against h: every listed pair (x, y) has h(y) > h(x). ∎

Exhaustive check: `key_lifecycle::tests::no_path_back_to_usable_states` and
`exhaustive_reachability_from_compromised`. Lemma 9(2) is NK-INV-014. The model also restricts *who*
may take each edge (`transition`): only the Owner activates; any trusted actor may declare compromise;
an untrusted actor takes no edge.

*Caveat.* The edge table above restates the reference model. If the two ever disagree, the model is
authoritative and this table is a documentation defect.

## 7. Threshold recovery

A recovery configuration is (𝒜𝓊𝓉𝒽, t) with |𝒜𝓊𝓉𝒽| = n and 2 ≤ t ≤ n. An action is authorized iff
the set of distinct, uncompromised authorities that approved it has size ≥ t.

The model enforces only *identity* distinctness. The security of the scheme against a coalition of fewer
than t authorities depends on the approval mechanism. A v0.4+ design will need t-of-n signatures
(independent ML-DSA signatures, counted), whose unforgeability reduces to SUF-CMA of each authority key.
The model does not claim that reduction today.

## 8. What the model does not cover

- Side channels, fault attacks and implementation correctness of the provider (A3).
- Quantum security of HKDF and HMAC beyond generic square-root speed-ups on key search.
- Hybrid combiners (`HYBRID_CRYPTOGRAPHY.md`): no hybrid is in v0.1.
- Composition with any application protocol.

## References

- NIST FIPS 203, FIPS 204, FIPS 205 (August 2024).
- NIST, *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography
  Standardization Process* (2016), §4.A.5 (security categories).
- NIST SP 800-38D (2007).
- RFC 5869 (HKDF).
- R. Cramer, V. Shoup, SIAM J. Comput. 33(1):167–226, 2003.
- H. Krawczyk, "Cryptographic Extraction and Key Derivation: The HKDF Scheme", CRYPTO 2010.
- D. Hofheinz, K. Hövelmanns, E. Kiltz, "A Modular Analysis of the Fujisaki–Okamoto Transformation",
  TCC 2017.
- H. Jiang, Z. Zhang, L. Chen, H. Wang, Z. Ma, "IND-CCA-secure Key Encapsulation Mechanism in the
  Quantum Random Oracle Model, Revisited", CRYPTO 2018.
- N. Bindel, M. Hamburg, K. Hövelmanns, A. Hülsing, E. Persichetti, "Tighter Proofs of CCA Security in
  the Quantum Random Oracle Model", TCC 2019.
- V. Lyubashevsky, "Fiat–Shamir with Aborts", ASIACRYPT 2009; "Lattice Signatures without Trapdoors",
  EUROCRYPT 2012.
- E. Kiltz, V. Lyubashevsky, C. Schaffner, "A Concrete Treatment of Fiat–Shamir Signatures in the
  Quantum Random-Oracle Model", EUROCRYPT 2018.
- P. Rogaway, "Authenticated-Encryption with Associated-Data", ACM CCS 2002.
- D. McGrew, J. Viega, "The Security and Performance of the Galois/Counter Mode of Operation",
  INDOCRYPT 2004.
- T. Iwata, K. Ohashi, K. Minematsu, "Breaking and Repairing GCM Security Proofs", CRYPTO 2012.
- M. Bellare, B. Tackmann, "The Multi-User Security of Authenticated Encryption: AES-GCM in TLS 1.3",
  CRYPTO 2016.
- A. Joux, "Authentication Failures in NIST version of GCM", 2006.

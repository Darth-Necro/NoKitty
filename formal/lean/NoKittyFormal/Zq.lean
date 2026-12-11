/-!
# Z_q facts for ML-KEM (FIPS 203 §2.4, §4.3)

Abstract-model theorems about `Nat` arithmetic modulo `q = 3329`. They are theorems about the
mathematical objects, not about any Rust function: the link to code is the differential tests and the
Kani harnesses (see `docs/assurance/MATH_ASSURANCE_PLAN.md` §5).

No unfinished-proof markers, no added axioms, no compiler-trusting evaluation (the checked list is in
`scripts/math-verify.sh`): `decide +kernel` evaluates in the Lean kernel and adds no
trusted component beyond the kernel.
-/
namespace NoKittyFormal

/-- The ML-KEM modulus. -/
def q : Nat := 3329

/-- Canonical residues are fixed by reduction. -/
theorem reduce_canonical (x : Nat) (h : x < q) : x % q = x := Nat.mod_eq_of_lt h

/-- Every reduction is canonical (closure: the result is a residue). -/
theorem reduce_lt (x : Nat) : x % q < q := Nat.mod_lt _ (by decide)

/-- Addition of canonical residues is closed and agrees with integer addition modulo `q`. -/
theorem add_closed (a b : Nat) (_ : a < q) (_ : b < q) : (a + b) % q < q := reduce_lt _

/-- Reduction is a ring homomorphism for `+`: reduce-then-add equals add-then-reduce. -/
theorem add_homomorphism (a b : Nat) : ((a % q) + (b % q)) % q = (a + b) % q :=
  (Nat.add_mod a b q).symm

/-- Reduction is a ring homomorphism for `*`. -/
theorem mul_homomorphism (a b : Nat) : ((a % q) * (b % q)) % q = (a * b) % q :=
  (Nat.mul_mod a b q).symm

/-- Additive inverse of a canonical residue exists and is canonical: `a + (q - a) ≡ 0`. -/
theorem neg_inverse (a : Nat) (h : a < q) : (a + (q - a) % q) % q = 0 := by
  unfold q at *
  omega

/-- `q` is prime (exhaustive trial division up to 57, since 58^2 > 3329). -/
theorem q_prime : ∀ d, d < q → 2 ≤ d → d * d ≤ q → q % d ≠ 0 := by
  unfold q
  decide +kernel

/-- `q - 1 = 2^8 * 13`: the factorization that decides which roots of unity exist. -/
theorem q_pred_factorization : q - 1 = 2 ^ 8 * 13 := by decide

/-- `ζ = 17` satisfies `ζ^128 ≡ -1 (mod q)`, hence is a primitive 256th root of unity
(order divides 256, and `ζ^128 ≠ 1`). -/
theorem zeta_pow_128 : 17 ^ 128 % q = q - 1 := by decide +kernel

theorem zeta_pow_256 : 17 ^ 256 % q = 1 := by decide +kernel

/-- Fermat's little theorem for every unit of Z_3329 (exhaustive over the 3328 units). -/
theorem fermat_all_units : ∀ a, a < q → 1 ≤ a → a ^ (q - 1) % q = 1 := by
  unfold q
  decide +kernel

/-- No unit of Z_3329 has order 512: whenever `a^512 ≡ 1`, already `a^256 ≡ 1`.
So no primitive 512th root of unity exists, and ML-KEM's NTT cannot split `X^256 + 1`
completely: FIPS 203 uses 128 quadratic factors instead. -/
theorem no_unit_of_order_512 : ∀ a, a < q → 1 ≤ a → a ^ 512 % q = 1 → a ^ 256 % q = 1 := by
  unfold q
  decide +kernel

end NoKittyFormal

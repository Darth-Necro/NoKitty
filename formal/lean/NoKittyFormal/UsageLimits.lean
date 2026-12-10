/-!
# Exact usage limits (SP 800-38D §8.3, §5.2.1.1)

All statements are about `Nat` and hold for *every* natural number, not for a bounded range.

Model: `q` independent uniform 96-bit IVs; the pairwise union bound on collision probability is
`q (q - 1) / 2^97`. The theorems below fix the arithmetic of the limits; the probability bound itself
(Boole's inequality) is cited, not formalized here (it needs a measure-theory library; see the plan, §5).
-/
namespace NoKittyFormal

/-- The pair bound at `n` invocations is at most `2^-33` exactly when `n ≤ 2^32`:
`n (n - 1) / 2^97 ≤ 2^-33  ⟺  n (n - 1) ≤ 2^64  ⟺  n ≤ 2^32`. -/
theorem gcm_iv_limit_exact (n : Nat) : n * (n - 1) ≤ 2 ^ 64 ↔ n ≤ 2 ^ 32 := by
  constructor
  · intro h
    apply Nat.le_of_not_lt
    intro hn
    have h1 : 2 ^ 32 + 1 ≤ n := hn
    have h2 : (2 ^ 32 + 1) * 2 ^ 32 ≤ n * (n - 1) :=
      Nat.mul_le_mul h1 (by omega)
    have h3 : 2 ^ 64 < (2 ^ 32 + 1) * 2 ^ 32 := by decide
    omega
  · intro h
    have h1 : n * (n - 1) ≤ 2 ^ 32 * (2 ^ 32 - 1) :=
      Nat.mul_le_mul h (by omega)
    have h2 : 2 ^ 32 * (2 ^ 32 - 1) < 2 ^ 64 := by decide
    omega

/-- At the limit the pair bound is strictly below `2^-33`. -/
theorem gcm_pair_bound_strict : 2 ^ 32 * (2 ^ 32 - 1) < 2 ^ 64 := by decide

/-- Maximum GCM plaintext: a 32-bit block counter, `J0` consumes one value: `2^32 - 2` blocks of 16 bytes. -/
theorem gcm_max_plaintext_bytes : 16 * (2 ^ 32 - 2) = 2 ^ 36 - 32 := by decide

/-- The same limit in bits, as the standard states it: `2^39 - 256`. -/
theorem gcm_max_plaintext_bits : 8 * (2 ^ 36 - 32) = 2 ^ 39 - 256 := by decide

/-- A per-key limit does not bound a fleet: the union bound is linear in the number of keys.
`k` keys at the limit have total bound `k * 2^32 (2^32 - 1) / 2^97`, which exceeds `2^-14` for `k = 2^20`:
`2^20 * 2^32 (2^32 - 1) > 2^83`. -/
theorem fleet_bound_exceeds_2_pow_neg_14 : 2 ^ 83 < 2 ^ 20 * (2 ^ 32 * (2 ^ 32 - 1)) := by decide

end NoKittyFormal

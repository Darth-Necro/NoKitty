/-!
# FIPS 203 `Compress_d` / `Decompress_d` (§4.2.1, eq. (4.7)-(4.9))

Integer forms: `round(a/b) = ⌊(2a + b) / 2b⌋` (round half up, FIPS 203 §2.3). Each theorem is proved by
exhaustive kernel evaluation over all of `Z_q` (or `Z_{2^d}`), separately for each width `d` that
FIPS 203 Table 2 uses (`d ∈ {1, 4, 5, 10, 11}`: the message bit, `d_v ∈ {4, 5}`, `d_u ∈ {10, 11}`).
The Rust model `reference-models/nokitty-mathref` tests every `d` in `1..=11`.

Per-width theorems (rather than one quantified over `d`) keep each kernel evaluation small; a single
`∀ d` statement exhausted memory in this environment.
-/
namespace NoKittyFormal

def Q : Nat := 3329

/-- `Compress_d(x) = round(2^d x / q) mod 2^d`. -/
def compress (d x : Nat) : Nat := (2 ^ (d + 1) * x + Q) / (2 * Q) % 2 ^ d

/-- `Decompress_d(y) = round(q y / 2^d)`. -/
def decompress (d y : Nat) : Nat := (2 * Q * y + 2 ^ d) / 2 ^ (d + 1)

/-- The standard's error bound `round(q / 2^(d+1))` (eq. (4.9)). -/
def errBound (d : Nat) : Nat := (Q + 2 ^ d) / 2 ^ (d + 1)

/-- Distance on the cycle `Z_q`. -/
def cyc (a b : Nat) : Nat :=
  let diff := if a ≥ b then a - b else b - a
  min diff (Q - diff)

/-- `Compress_d` lands in `Z_{2^d}` for every `d` (it is reduced modulo `2^d`). -/
theorem compress_range (d x : Nat) : compress d x < 2 ^ d :=
  Nat.mod_lt _ (Nat.pow_pos (by decide))

/-- Width 1: `Decompress_1` lands in `Z_q`. -/
theorem decompress_range_1 : ∀ y, y < 2 ^ 1 → decompress 1 y < Q := by
  unfold decompress Q; decide +kernel

/-- Width 1: the round-trip error is at most the standard's bound, for every `x ∈ Z_q`. -/
theorem roundtrip_error_bound_1 :
    ∀ x, x < Q → cyc (decompress 1 (compress 1 x) % Q) x ≤ errBound 1 := by
  unfold decompress compress cyc errBound Q; decide +kernel

/-- Width 1: `Compress ∘ Decompress = id` on `Z_{2^1}`. -/
theorem compress_decompress_id_1 : ∀ y, y < 2 ^ 1 → compress 1 (decompress 1 y) = y := by
  unfold decompress compress Q; decide +kernel

/-- Width 1: the tie `Decompress(2^(1-1)) = 1665` rounds up (`q/2 = 1664.5`). -/
theorem decompress_tie_rounds_up_1 : decompress 1 (2 ^ (1 - 1)) = 1665 := by
  unfold decompress Q; decide

/-- Width 4: `Decompress_4` lands in `Z_q`. -/
theorem decompress_range_4 : ∀ y, y < 2 ^ 4 → decompress 4 y < Q := by
  unfold decompress Q; decide +kernel

/-- Width 4: the round-trip error is at most the standard's bound, for every `x ∈ Z_q`. -/
theorem roundtrip_error_bound_4 :
    ∀ x, x < Q → cyc (decompress 4 (compress 4 x) % Q) x ≤ errBound 4 := by
  unfold decompress compress cyc errBound Q; decide +kernel

/-- Width 4: `Compress ∘ Decompress = id` on `Z_{2^4}`. -/
theorem compress_decompress_id_4 : ∀ y, y < 2 ^ 4 → compress 4 (decompress 4 y) = y := by
  unfold decompress compress Q; decide +kernel

/-- Width 4: the tie `Decompress(2^(4-1)) = 1665` rounds up (`q/2 = 1664.5`). -/
theorem decompress_tie_rounds_up_4 : decompress 4 (2 ^ (4 - 1)) = 1665 := by
  unfold decompress Q; decide

/-- Width 5: `Decompress_5` lands in `Z_q`. -/
theorem decompress_range_5 : ∀ y, y < 2 ^ 5 → decompress 5 y < Q := by
  unfold decompress Q; decide +kernel

/-- Width 5: the round-trip error is at most the standard's bound, for every `x ∈ Z_q`. -/
theorem roundtrip_error_bound_5 :
    ∀ x, x < Q → cyc (decompress 5 (compress 5 x) % Q) x ≤ errBound 5 := by
  unfold decompress compress cyc errBound Q; decide +kernel

/-- Width 5: `Compress ∘ Decompress = id` on `Z_{2^5}`. -/
theorem compress_decompress_id_5 : ∀ y, y < 2 ^ 5 → compress 5 (decompress 5 y) = y := by
  unfold decompress compress Q; decide +kernel

/-- Width 5: the tie `Decompress(2^(5-1)) = 1665` rounds up (`q/2 = 1664.5`). -/
theorem decompress_tie_rounds_up_5 : decompress 5 (2 ^ (5 - 1)) = 1665 := by
  unfold decompress Q; decide

/-- Width 10: `Decompress_10` lands in `Z_q`. -/
theorem decompress_range_10 : ∀ y, y < 2 ^ 10 → decompress 10 y < Q := by
  unfold decompress Q; decide +kernel

/-- Width 10: the round-trip error is at most the standard's bound, for every `x ∈ Z_q`. -/
theorem roundtrip_error_bound_10 :
    ∀ x, x < Q → cyc (decompress 10 (compress 10 x) % Q) x ≤ errBound 10 := by
  unfold decompress compress cyc errBound Q; decide +kernel

/-- Width 10: `Compress ∘ Decompress = id` on `Z_{2^10}`. -/
theorem compress_decompress_id_10 : ∀ y, y < 2 ^ 10 → compress 10 (decompress 10 y) = y := by
  unfold decompress compress Q; decide +kernel

/-- Width 10: the tie `Decompress(2^(10-1)) = 1665` rounds up (`q/2 = 1664.5`). -/
theorem decompress_tie_rounds_up_10 : decompress 10 (2 ^ (10 - 1)) = 1665 := by
  unfold decompress Q; decide

/-- Width 11: `Decompress_11` lands in `Z_q`. -/
theorem decompress_range_11 : ∀ y, y < 2 ^ 11 → decompress 11 y < Q := by
  unfold decompress Q; decide +kernel

/-- Width 11: the round-trip error is at most the standard's bound, for every `x ∈ Z_q`. -/
theorem roundtrip_error_bound_11 :
    ∀ x, x < Q → cyc (decompress 11 (compress 11 x) % Q) x ≤ errBound 11 := by
  unfold decompress compress cyc errBound Q; decide +kernel

/-- Width 11: `Compress ∘ Decompress = id` on `Z_{2^11}`. -/
theorem compress_decompress_id_11 : ∀ y, y < 2 ^ 11 → compress 11 (decompress 11 y) = y := by
  unfold decompress compress Q; decide +kernel

/-- Width 11: the tie `Decompress(2^(11-1)) = 1665` rounds up (`q/2 = 1664.5`). -/
theorem decompress_tie_rounds_up_11 : decompress 11 (2 ^ (11 - 1)) = 1665 := by
  unfold decompress Q; decide

end NoKittyFormal

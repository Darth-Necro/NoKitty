/-!
# 12-bit coefficient packing (FIPS 203 Algorithms 5 and 6, `d = 12`) and the §7.2 modulus check

Three bytes `(b0, b1, b2)` carry two 12-bit little-endian coefficients
`c0 = b0 + 256 (b1 mod 16)` and `c1 = ⌊b1 / 16⌋ + 16 b2`. All statements are over every natural number
within the stated byte range (proved by `omega`, not enumerated).
-/
namespace NoKittyFormal

def c0 (b0 b1 : Nat) : Nat := b0 + 256 * (b1 % 16)
def c1 (b1 b2 : Nat) : Nat := b1 / 16 + 16 * b2

/-- Both coefficients are 12-bit. -/
theorem coefficients_are_12_bit (b0 b1 b2 : Nat) (h0 : b0 < 256) (h1 : b1 < 256) (h2 : b2 < 256) :
    c0 b0 b1 < 4096 ∧ c1 b1 b2 < 4096 := by
  unfold c0 c1
  omega

/-- Injectivity: the pair `(c0, c1)` determines the three bytes. A non-canonical or ambiguous reading
of the packed bytes is therefore impossible. -/
theorem packing_injective (b0 b1 b2 b0' b1' b2' : Nat)
    (h0 : b0 < 256) (h1 : b1 < 256) (h2 : b2 < 256)
    (h0' : b0' < 256) (h1' : b1' < 256) (h2' : b2' < 256)
    (e0 : c0 b0 b1 = c0 b0' b1') (e1 : c1 b1 b2 = c1 b1' b2') :
    b0 = b0' ∧ b1 = b1' ∧ b2 = b2' := by
  unfold c0 c1 at *
  omega

/-- Surjectivity onto pairs of 12-bit values: every `(x, y)` with `x, y < 4096` is some three bytes' reading.
Together with injectivity: the packing is a bijection between 3-byte strings and pairs of 12-bit values. -/
theorem packing_surjective (x y : Nat) (hx : x < 4096) (hy : y < 4096) :
    ∃ b0 b1 b2, b0 < 256 ∧ b1 < 256 ∧ b2 < 256 ∧ c0 b0 b1 = x ∧ c1 b1 b2 = y := by
  refine ⟨x % 256, x / 256 + 16 * (y % 16), y / 16, ?_, ?_, ?_, ?_, ?_⟩ <;> (try simp only [c0]) <;> (try simp only [c1]) <;> omega

/-- The `ByteEncode_12 ∘ ByteDecode_12` fixed-point criterion of FIPS 203 §7.2 is exactly `v < q`
for a 12-bit value `v` (decode reduces modulo `q`; re-encoding changes it iff it was `≥ q`). -/
theorem modulus_check_iff_below_q (v : Nat) (_ : v < 4096) : v % 3329 = v ↔ v < 3329 := by
  omega

end NoKittyFormal

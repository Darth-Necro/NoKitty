//! Exact arithmetic in a prime field `Z_q`, for the two moduli `NoKitty`'s algorithms use.
//!
//! Domain convention: operands of [`Modulus::add`], [`Modulus::sub`], [`Modulus::mul`] and
//! [`Modulus::inv`] must already be canonical residues (`0 <= x < q`). A non-canonical operand is an error,
//! not silently reduced, because accepting it would hide the very serialization defects (FIPS 203 §7.2)
//! this model exists to expose. [`Modulus::reduce`] is the one explicit reduction.

/// A prime modulus. Constructed only through the two named constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modulus {
    q: u32,
    /// Algorithm family, for diagnostics only.
    name: &'static str,
}

/// ML-KEM modulus `q = 3329 = 13·2^8 + 1` (FIPS 203 §2.4, Table 1).
pub const MLKEM: Modulus = Modulus {
    q: 3329,
    name: "ML-KEM",
};
/// ML-DSA modulus `q = 8380417 = 2^23 - 2^13 + 1` (FIPS 204 Table 1).
pub const MLDSA: Modulus = Modulus {
    q: 8_380_417,
    name: "ML-DSA",
};

/// ML-KEM's `ζ = 17`, a primitive 256-th root of unity modulo 3329 (FIPS 203 §4.3).
pub const MLKEM_ZETA: u32 = 17;
/// ML-DSA's `ζ = 1753`, a primitive 512-th root of unity modulo 8380417 (FIPS 204 §7.5).
pub const MLDSA_ZETA: u32 = 1753;

/// Domain violations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZqError {
    /// An operand was `>= q`.
    NotCanonical,
    /// Zero has no multiplicative inverse.
    ZeroHasNoInverse,
}

impl Modulus {
    /// The modulus value.
    pub const fn value(self) -> u32 {
        self.q
    }

    /// Algorithm family label.
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// `0 <= x < q`.
    pub const fn is_canonical(self, x: u32) -> bool {
        x < self.q
    }

    /// The canonical residue of any 64-bit integer: `x mod q`.
    pub const fn reduce(self, x: u64) -> u32 {
        (x % self.q as u64) as u32 // result < q <= u32::MAX
    }

    fn check(self, x: u32) -> Result<(), ZqError> {
        if self.is_canonical(x) {
            Ok(())
        } else {
            Err(ZqError::NotCanonical)
        }
    }

    /// `(a + b) mod q` for canonical `a`, `b`.
    pub fn add(self, a: u32, b: u32) -> Result<u32, ZqError> {
        self.check(a)?;
        self.check(b)?;
        Ok(self.reduce(u64::from(a) + u64::from(b)))
    }

    /// `(a - b) mod q` for canonical `a`, `b`.
    pub fn sub(self, a: u32, b: u32) -> Result<u32, ZqError> {
        self.check(a)?;
        self.check(b)?;
        Ok(self.reduce(u64::from(a) + u64::from(self.q) - u64::from(b)))
    }

    /// `(-a) mod q` for canonical `a`.
    pub fn neg(self, a: u32) -> Result<u32, ZqError> {
        self.sub(0, a)
    }

    /// `(a · b) mod q` for canonical `a`, `b`. The product is below `q^2 < 2^46`, so `u64` cannot overflow.
    pub fn mul(self, a: u32, b: u32) -> Result<u32, ZqError> {
        self.check(a)?;
        self.check(b)?;
        Ok(self.reduce(u64::from(a) * u64::from(b)))
    }

    /// `a^e mod q` by square-and-multiply, for canonical `a`.
    pub fn pow(self, a: u32, mut e: u64) -> Result<u32, ZqError> {
        self.check(a)?;
        let (mut base, mut acc) = (a, self.reduce(1));
        while e > 0 {
            if e & 1 == 1 {
                acc = self.mul(acc, base)?;
            }
            base = self.mul(base, base)?;
            e >>= 1;
        }
        Ok(acc)
    }

    /// Multiplicative inverse by the extended Euclidean algorithm (not by Fermat, so that
    /// [`Modulus::pow`] and [`Modulus::inv`] cross-check each other in the tests).
    pub fn inv(self, a: u32) -> Result<u32, ZqError> {
        self.check(a)?;
        if a == 0 {
            return Err(ZqError::ZeroHasNoInverse);
        }
        // Invariant: r0 = s0·a (mod q), r1 = s1·a (mod q).
        let (mut r0, mut r1) = (i64::from(self.q), i64::from(a));
        let (mut s0, mut s1) = (0_i64, 1_i64);
        while r1 != 0 {
            let quo = r0 / r1;
            (r0, r1) = (r1, r0 - quo * r1);
            (s0, s1) = (s1, s0 - quo * s1);
        }
        debug_assert_eq!(r0, 1, "q is prime, so gcd(a, q) = 1 for 0 < a < q");
        Ok(s0.rem_euclid(i64::from(self.q)) as u32) // rem_euclid result is in [0, q)
    }

    /// The centered representative of `a` in `[-(q-1)/2, (q-1)/2]` (`q` is odd).
    pub fn centered(self, a: u32) -> Result<i32, ZqError> {
        self.check(a)?;
        let half = self.q / 2;
        Ok(if a > half {
            a as i32 - self.q as i32
        } else {
            a as i32
        }) // q < 2^31, so the casts are exact
    }

    /// The multiplicative order of a nonzero canonical `a`: the least `k >= 1` with `a^k = 1`.
    ///
    /// Computed from the factorization of `q - 1` (trial division, exact), so it never iterates `k`.
    pub fn order(self, a: u32) -> Result<u32, ZqError> {
        self.check(a)?;
        if a == 0 {
            return Err(ZqError::ZeroHasNoInverse);
        }
        let mut k = self.q - 1;
        let mut n = self.q - 1;
        let mut p = 2_u32;
        while u64::from(p) * u64::from(p) <= u64::from(n) {
            if n.is_multiple_of(p) {
                while n.is_multiple_of(p) {
                    n /= p;
                }
                while k.is_multiple_of(p) && self.pow(a, u64::from(k / p))? == 1 {
                    k /= p;
                }
            }
            p += 1;
        }
        if n > 1 {
            let p = n;
            while k.is_multiple_of(p) && self.pow(a, u64::from(k / p))? == 1 {
                k /= p;
            }
        }
        Ok(k)
    }

    /// Whether `q` is prime, by trial division (exact; `q < 2^23`).
    pub fn is_prime(self) -> bool {
        let mut i = 2_u32;
        while u64::from(i) * u64::from(i) <= u64::from(self.q) {
            if self.q.is_multiple_of(i) {
                return false;
            }
            i += 1;
        }
        self.q >= 2
    }
}

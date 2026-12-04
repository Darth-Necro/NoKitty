//! AES-256-GCM usage limits (`AUTHENTICATED_ENCRYPTION.md` §4-§5).
//!
//! * SP 800-38D §8.3: with randomly generated 96-bit IVs (§8.2.2), the total
//!   number of invocations of the authenticated encryption function with one
//!   key shall not exceed 2^32.
//! * SP 800-38D §5.2.1.1: len(P) <= 2^39 - 256 bits, i.e. 2^36 - 32 bytes.
//! * `NoKitty` v0.1 one-shot limit: 64 MiB (`RESOURCE_LIMITS.md`), well below the
//!   standard's bound.

use std::sync::atomic::{AtomicU64, Ordering};

/// SP 800-38D §8.3 random-IV invocation bound.
pub const SP800_38D_RANDOM_IV_LIMIT: u64 = 1 << 32;
/// SP 800-38D maximum plaintext, bytes.
pub const SP800_38D_MAX_PLAINTEXT: u64 = (1 << 36) - 32;
/// `NoKitty` v0.1 one-shot plaintext / ciphertext limit, bytes.
pub const NOKITTY_ONE_SHOT_MAX: u64 = 64 * 1024 * 1024;
/// `NoKitty` v0.1 associated-data limit, bytes.
pub const NOKITTY_AAD_MAX: u64 = 64 * 1024;

/// Per-key invocation budget held by the facade's key wrapper. Atomic so the
/// bound holds under concurrent use of one key handle.
#[derive(Debug)]
pub struct InvocationBudget {
    used: AtomicU64,
    limit: u64,
}

/// Budget or size violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitError {
    /// Key exhausted; a new key is required.
    KeyExhausted,
    /// Plaintext too large.
    PlaintextTooLarge,
    /// AAD too large.
    AadTooLarge,
}

impl InvocationBudget {
    /// Fresh budget with the SP 800-38D bound.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limit(SP800_38D_RANDOM_IV_LIMIT)
    }
    /// Budget with a lower (never higher) limit.
    #[must_use]
    pub fn with_limit(limit: u64) -> Self {
        InvocationBudget {
            used: AtomicU64::new(0),
            limit: limit.min(SP800_38D_RANDOM_IV_LIMIT),
        }
    }
    /// Reserve one invocation BEFORE calling the provider. A reservation is
    /// never returned, even if the provider call fails (a failed call may
    /// still have consumed a nonce).
    ///
    /// # Errors
    ///
    /// `LimitError::KeyExhausted` once the key's budget is used up.
    pub fn reserve(&self) -> Result<u64, LimitError> {
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            if cur >= self.limit {
                return Err(LimitError::KeyExhausted);
            }
            match self
                .used
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Ok(cur + 1),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl InvocationBudget {
    /// Invocations reserved so far. Never decreases.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }
}

impl Default for InvocationBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// Pre-provider size check for Seal / Open.
///
/// # Errors
///
/// `PlaintextTooLarge` or `AadTooLarge` when a length exceeds its limit.
pub fn check_sizes(plaintext_or_ct_len: u64, aad_len: u64) -> Result<(), LimitError> {
    if plaintext_or_ct_len > NOKITTY_ONE_SHOT_MAX || plaintext_or_ct_len > SP800_38D_MAX_PLAINTEXT {
        return Err(LimitError::PlaintextTooLarge);
    }
    if aad_len > NOKITTY_AAD_MAX {
        return Err(LimitError::AadTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn constants_match_standard() {
        assert_eq!(SP800_38D_RANDOM_IV_LIMIT, 4_294_967_296);
        assert_eq!(SP800_38D_MAX_PLAINTEXT * 8, (1u64 << 39) - 256);
    }

    #[test]
    fn budget_is_exact_and_never_exceeds_standard() {
        let b = InvocationBudget::with_limit(3);
        assert_eq!(b.reserve(), Ok(1));
        assert_eq!(b.reserve(), Ok(2));
        assert_eq!(b.reserve(), Ok(3));
        assert_eq!(b.reserve(), Err(LimitError::KeyExhausted));
        assert_eq!(
            InvocationBudget::with_limit(u64::MAX).limit,
            SP800_38D_RANDOM_IV_LIMIT
        );
    }

    #[test]
    fn budget_holds_under_concurrency() {
        let b = Arc::new(InvocationBudget::with_limit(10_000));
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let b = b.clone();
                std::thread::spawn(move || (0..5_000).filter(|_| b.reserve().is_ok()).count())
            })
            .collect();
        let total: usize = hs.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, 10_000);
    }

    #[test]
    fn sizes() {
        assert!(check_sizes(NOKITTY_ONE_SHOT_MAX, NOKITTY_AAD_MAX).is_ok());
        assert_eq!(
            check_sizes(NOKITTY_ONE_SHOT_MAX + 1, 0),
            Err(LimitError::PlaintextTooLarge)
        );
        assert_eq!(
            check_sizes(0, NOKITTY_AAD_MAX + 1),
            Err(LimitError::AadTooLarge)
        );
    }
}

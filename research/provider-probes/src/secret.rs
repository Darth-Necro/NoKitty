//! Secret-bearing byte container used by the probes.
//!
//! * No `Display`, `Clone`, `Serialize`, or `Deref`; `Debug` is redacted.
//! * Contents are zeroized on drop (best effort: copies made by the allocator, the OS, swap, core
//!   dumps, registers or the provider library are NOT covered).
//! * Equality is via CRYPTO_MEMCMP (`openssl::memcmp::eq`), never `==` on slices.
use std::fmt;
use zeroize::Zeroizing;

pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(v: Vec<u8>) -> Self {
        Secret(Zeroizing::new(v))
    }
    pub fn zeroed(len: usize) -> Self {
        Secret(Zeroizing::new(vec![0u8; len]))
    }
    /// Explicit, greppable access to the raw bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn truncate(&mut self, n: usize) {
        self.0.truncate(n)
    }
    /// Length-checked comparison; for equal lengths uses CRYPTO_memcmp.
    pub fn ct_eq(&self, other: &Secret) -> bool {
        self.len() == other.len() && openssl::memcmp::eq(self.expose(), other.expose())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret(<redacted, {} bytes>)", self.0.len())
    }
}

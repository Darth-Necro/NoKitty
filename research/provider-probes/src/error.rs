//! Prototype error taxonomy (proposal for architectural review; see PROVIDER_COMPATIBILITY.md).
//! Errors carry a category, the operation name and provider-supplied *library/reason* text only
//! (OpenSSL `ERR_error_string_n` output contains no key, plaintext or secret data).
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    ProviderUnavailable,
    UnsupportedAlgorithm,
    InvalidInputLength,
    InvalidKey,
    InvalidCiphertext,
    AuthenticationFailure,
    VerificationFailure,
    RandomnessFailure,
    Internal,
}

#[derive(Debug)]
pub struct Error {
    pub kind: Kind,
    pub op: &'static str,
    pub detail: String,
}

impl Error {
    pub fn new(kind: Kind, op: &'static str, detail: impl Into<String>) -> Self {
        Error {
            kind,
            op,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} in {}: {}", self.kind, self.op, self.detail)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

//! Error taxonomy. Normative source: `specifications/ERROR_CONTRACT.md`.

use crate::policy::DenyReason;
use std::fmt;

/// Public error categories. `#[non_exhaustive]` in production.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    ProviderUnavailable,
    ProviderInitialization,
    ProviderVersionRejected,
    ProviderNotAuthorized,
    ProviderMismatch,
    UnsupportedAlgorithm,
    UnauthorizedAlgorithm,
    UnsupportedOperation,
    InvalidKey,
    KeyUsageViolation,
    KeyStateViolation,
    KeyInvocationLimitReached,
    InvalidInputLength,
    MalformedEncoding,
    UnknownAlgorithmIdentifier,
    UnsupportedFormatVersion,
    AuthenticationFailed,
    InvalidSignature,
    RandomnessFailure,
    ResourceLimitExceeded,
    InternalProviderFailure,
    InvalidPolicy,
    PolicyDenied,
    PolicyExpired,
    UnauthorizedMigration,
    UnauthorizedRecovery,
    Internal,
}

impl ErrorKind {
    /// CLI process exit status (`ERROR_CONTRACT.md` §6). 0 is never returned.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        use ErrorKind::{
            AuthenticationFailed, Internal, InternalProviderFailure, InvalidInputLength,
            InvalidKey, InvalidPolicy, InvalidSignature, KeyInvocationLimitReached,
            KeyStateViolation, KeyUsageViolation, MalformedEncoding, PolicyDenied, PolicyExpired,
            ProviderInitialization, ProviderMismatch, ProviderNotAuthorized, ProviderUnavailable,
            ProviderVersionRejected, RandomnessFailure, ResourceLimitExceeded,
            UnauthorizedAlgorithm, UnauthorizedMigration, UnauthorizedRecovery,
            UnknownAlgorithmIdentifier, UnsupportedAlgorithm, UnsupportedFormatVersion,
            UnsupportedOperation,
        };
        match self {
            InvalidSignature => 3,
            AuthenticationFailed => 4,
            PolicyDenied
            | PolicyExpired
            | UnauthorizedAlgorithm
            | ProviderNotAuthorized
            | KeyUsageViolation
            | KeyStateViolation
            | KeyInvocationLimitReached
            | UnauthorizedMigration
            | UnauthorizedRecovery => 5,
            UnsupportedAlgorithm
            | UnsupportedOperation
            | UnsupportedFormatVersion
            | UnknownAlgorithmIdentifier => 6,
            InvalidKey | InvalidInputLength | MalformedEncoding => 7,
            ResourceLimitExceeded => 8,
            ProviderUnavailable
            | ProviderInitialization
            | ProviderVersionRejected
            | ProviderMismatch
            | InternalProviderFailure
            | RandomnessFailure => 9,
            InvalidPolicy => 10,
            Internal => 70,
        }
    }

    /// Fixed, secret-free description.
    #[must_use]
    pub const fn description(self) -> &'static str {
        use ErrorKind::{
            AuthenticationFailed, Internal, InternalProviderFailure, InvalidInputLength,
            InvalidKey, InvalidPolicy, InvalidSignature, KeyInvocationLimitReached,
            KeyStateViolation, KeyUsageViolation, MalformedEncoding, PolicyDenied, PolicyExpired,
            ProviderInitialization, ProviderMismatch, ProviderNotAuthorized, ProviderUnavailable,
            ProviderVersionRejected, RandomnessFailure, ResourceLimitExceeded,
            UnauthorizedAlgorithm, UnauthorizedMigration, UnauthorizedRecovery,
            UnknownAlgorithmIdentifier, UnsupportedAlgorithm, UnsupportedFormatVersion,
            UnsupportedOperation,
        };
        match self {
            ProviderUnavailable => "cryptographic provider unavailable",
            ProviderInitialization => "cryptographic provider failed to initialize",
            ProviderVersionRejected => "cryptographic provider version not accepted",
            ProviderNotAuthorized => "cryptographic provider not authorized by policy",
            ProviderMismatch => "key belongs to a different provider",
            UnsupportedAlgorithm => "algorithm not supported by the bound provider",
            UnauthorizedAlgorithm => "algorithm not authorized",
            UnsupportedOperation => "operation not supported",
            InvalidKey => "invalid key",
            KeyUsageViolation => "key not permitted for this operation",
            KeyStateViolation => "key lifecycle state forbids this operation",
            KeyInvocationLimitReached => "key invocation limit reached",
            InvalidInputLength => "invalid input length",
            MalformedEncoding => "malformed encoding",
            UnknownAlgorithmIdentifier => "unknown algorithm identifier",
            UnsupportedFormatVersion => "unsupported format version",
            AuthenticationFailed => "authentication failed",
            InvalidSignature => "invalid signature",
            RandomnessFailure => "randomness source failure",
            ResourceLimitExceeded => "resource limit exceeded",
            InternalProviderFailure => "internal provider failure",
            InvalidPolicy => "invalid policy",
            PolicyDenied => "operation denied by policy",
            PolicyExpired => "policy expired",
            UnauthorizedMigration => "migration not authorized",
            UnauthorizedRecovery => "recovery not authorized",
            Internal => "internal error",
        }
    }
}

/// Public error: a kind plus a static context string. Carries no runtime data,
/// so it cannot carry secret-dependent content (NK-INV-007, NK-INV-018).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    context: &'static str,
}

impl Error {
    /// Construct.
    #[must_use]
    pub const fn new(kind: ErrorKind, context: &'static str) -> Self {
        Error { kind, context }
    }
    /// Kind.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.description(), self.context)
    }
}

impl std::error::Error for Error {}

impl From<DenyReason> for ErrorKind {
    fn from(d: DenyReason) -> ErrorKind {
        use DenyReason::{
            AlgorithmNotExecutable, BelowMinimumCategory, ExplicitDeny,
            ImportedSymmetricKeySealForbidden, KeyAlgorithmMismatch, KeyPresenceMismatch,
            KeyStateForbids, LegacyAlgorithmProducing, NoApplicableRule, OperationNotApplicable,
            PolicyExpired, ProviderClassMismatch, ProviderLacksCapability, ProviderNotAuthorized,
            ProviderVersionRejected, ResearchOnlyAlgorithm, TimeRequired,
        };
        match d {
            TimeRequired
            | NoApplicableRule
            | ExplicitDeny
            | BelowMinimumCategory
            | ImportedSymmetricKeySealForbidden => ErrorKind::PolicyDenied,
            PolicyExpired => ErrorKind::PolicyExpired,
            OperationNotApplicable => ErrorKind::UnsupportedOperation,
            AlgorithmNotExecutable(_) | ResearchOnlyAlgorithm | LegacyAlgorithmProducing => {
                ErrorKind::UnauthorizedAlgorithm
            }
            ProviderNotAuthorized | ProviderClassMismatch => ErrorKind::ProviderNotAuthorized,
            ProviderVersionRejected => ErrorKind::ProviderVersionRejected,
            ProviderLacksCapability => ErrorKind::UnsupportedAlgorithm,
            KeyAlgorithmMismatch | KeyPresenceMismatch => ErrorKind::KeyUsageViolation,
            KeyStateForbids(_) => ErrorKind::KeyStateViolation,
        }
    }
}

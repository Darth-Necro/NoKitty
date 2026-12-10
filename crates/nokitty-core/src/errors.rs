//! Error taxonomy. Normative source: `specifications/ERROR_CONTRACT.md`.

use crate::policy::DenyReason;
use std::fmt;

/// Public error categories.
///
/// Non-exhaustive (`PUBLIC_API.md` §5): a match outside `nokitty-core` that names every variant still
/// needs a wildcard arm, so adding a variant is not a breaking change.
///
/// ```compile_fail,E0004
/// fn f(x: nokitty_core::errors::ErrorKind) -> u8 {
///     match x {
/// #       nokitty_core::errors::ErrorKind::ProviderUnavailable => 0,
/// #       nokitty_core::errors::ErrorKind::ProviderInitialization => 0,
/// #       nokitty_core::errors::ErrorKind::ProviderVersionRejected => 0,
/// #       nokitty_core::errors::ErrorKind::ProviderNotAuthorized => 0,
/// #       nokitty_core::errors::ErrorKind::ProviderMismatch => 0,
/// #       nokitty_core::errors::ErrorKind::UnsupportedAlgorithm => 0,
/// #       nokitty_core::errors::ErrorKind::UnauthorizedAlgorithm => 0,
/// #       nokitty_core::errors::ErrorKind::UnsupportedOperation => 0,
/// #       nokitty_core::errors::ErrorKind::InvalidKey => 0,
/// #       nokitty_core::errors::ErrorKind::KeyUsageViolation => 0,
/// #       nokitty_core::errors::ErrorKind::KeyStateViolation => 0,
/// #       nokitty_core::errors::ErrorKind::KeyInvocationLimitReached => 0,
/// #       nokitty_core::errors::ErrorKind::InvalidInputLength => 0,
/// #       nokitty_core::errors::ErrorKind::MalformedEncoding => 0,
/// #       nokitty_core::errors::ErrorKind::UnknownAlgorithmIdentifier => 0,
/// #       nokitty_core::errors::ErrorKind::UnsupportedFormatVersion => 0,
/// #       nokitty_core::errors::ErrorKind::AuthenticationFailed => 0,
/// #       nokitty_core::errors::ErrorKind::InvalidSignature => 0,
/// #       nokitty_core::errors::ErrorKind::RandomnessFailure => 0,
/// #       nokitty_core::errors::ErrorKind::ResourceLimitExceeded => 0,
/// #       nokitty_core::errors::ErrorKind::InternalProviderFailure => 0,
/// #       nokitty_core::errors::ErrorKind::InvalidPolicy => 0,
/// #       nokitty_core::errors::ErrorKind::PolicyDenied => 0,
/// #       nokitty_core::errors::ErrorKind::PolicyExpired => 0,
/// #       nokitty_core::errors::ErrorKind::UnauthorizedMigration => 0,
/// #       nokitty_core::errors::ErrorKind::UnauthorizedRecovery => 0,
/// #       nokitty_core::errors::ErrorKind::Internal => 0,
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// No authorized provider is loaded. Exit code 9.
    ProviderUnavailable,
    /// The provider failed to initialize, or the contract version mismatched. Exit code 9.
    ProviderInitialization,
    /// The provider's runtime version is outside the accepted ranges. Exit code 9.
    ProviderVersionRejected,
    /// The provider id or class is not authorized by the policy. Exit code 5.
    ProviderNotAuthorized,
    /// A key handle belongs to another provider. Exit code 9.
    ProviderMismatch,
    /// The algorithm is authorized, but the bound provider lacks the capability. Exit code 6.
    UnsupportedAlgorithm,
    /// The registry classification forbids the algorithm (disabled, unknown, research, or legacy
    /// used for producing). Exit code 5.
    UnauthorizedAlgorithm,
    /// The operation does not apply to the algorithm family, or a seed was not retained. Exit code 6.
    UnsupportedOperation,
    /// Key encoding or validation failed (length, FIPS 203 §7.2/§7.3 checks, DER structure). Exit
    /// code 7.
    InvalidKey,
    /// The key is bound to another algorithm, or the protocol expected another algorithm. Exit code 5.
    KeyUsageViolation,
    /// The key's lifecycle state forbids the operation. Exit code 5.
    KeyStateViolation,
    /// The AES-GCM per-key invocation budget is exhausted; retry with a new key. Exit code 5.
    KeyInvocationLimitReached,
    /// A length is outside the exact or permitted bounds. Exit code 7.
    InvalidInputLength,
    /// A DER, PEM or structure parse failed. Exit code 7.
    MalformedEncoding,
    /// An OID or identifier string is unknown. Exit code 6.
    UnknownAlgorithmIdentifier,
    /// The format is recognized but its version is not. Exit code 6.
    UnsupportedFormatVersion,
    /// The AEAD tag did not match. No plaintext is released. Exit code 4.
    AuthenticationFailed,
    /// The signature did not verify, or verification could not complete. Exit code 3.
    InvalidSignature,
    /// The DRBG or entropy source failed; the operation should be terminated. Exit code 9.
    RandomnessFailure,
    /// A size or allocation limit was exceeded. Exit code 8.
    ResourceLimitExceeded,
    /// An unclassified provider failure. Exit code 9.
    InternalProviderFailure,
    /// The policy failed validation. Exit code 10.
    InvalidPolicy,
    /// Policy evaluation denied the request. Exit code 5.
    PolicyDenied,
    /// The request falls outside the policy validity window. Exit code 5.
    PolicyExpired,
    /// Migration authorization failed. Exit code 5.
    UnauthorizedMigration,
    /// Recovery authorization failed. Exit code 5.
    UnauthorizedRecovery,
    /// A defect in this library. Exit code 70.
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

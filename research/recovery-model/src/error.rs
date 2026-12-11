use std::fmt;

/// Every way the model refuses an input or a computation. Nothing is rounded, guessed or silently truncated:
/// when the exact answer cannot be produced the caller gets one of these instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A probability with a zero denominator or a numerator above its denominator.
    BadProbability,
    /// A name that is empty, longer than 48 bytes or outside `[A-Za-z0-9._-]`.
    BadName(String),
    /// Two nodes (events or gates) share a name.
    DuplicateName(String),
    /// A reference to a node that does not exist yet. Nodes can only refer to nodes created before them,
    /// so a cycle cannot be constructed at all.
    UnknownNode(String),
    /// A gate with no inputs, a repeated input, or an `atleast` threshold outside `1..=inputs`.
    BadGate(String),
    /// The model has no top node.
    NoTop,
    /// A basic event or gate that the top node does not depend on. Refused rather than ignored.
    Unused(String),
    /// More basic events than [`crate::MAX_EVENTS`].
    TooManyEvents,
    /// The product of the event denominators exceeds [`crate::MAX_DENOMINATOR_PRODUCT`], or an intermediate
    /// value overflowed 128 bits.
    Overflow,
    /// Too many minimal cut sets or intermediate rows for the exact method.
    TooLarge,
    /// A subtraction whose exact result would be negative.
    Negative,
    /// A beta-factor group that cannot be represented.
    BadGroup(String),
    /// Malformed scenario text.
    Parse {
        /// One-based line number.
        line: usize,
        /// What is wrong with the line.
        reason: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadProbability => {
                f.write_str("probability needs a non-zero denominator and a numerator not above it")
            }
            Error::BadName(n) => {
                write!(f, "invalid name {n:?} (1 to 48 bytes of A-Z a-z 0-9 . _ -)")
            }
            Error::DuplicateName(n) => write!(f, "name {n:?} is used twice"),
            Error::UnknownNode(n) => {
                write!(f, "{n:?} does not name an event or gate defined earlier")
            }
            Error::BadGate(n) => write!(
                f,
                "gate {n:?} is malformed (needs distinct inputs; atleast needs 1 <= k <= inputs)"
            ),
            Error::NoTop => f.write_str("the model has no top node"),
            Error::Unused(n) => write!(
                f,
                "{n:?} is not used by the top node; remove it or reference it"
            ),
            Error::TooManyEvents => write!(f, "more than {} basic events", crate::MAX_EVENTS),
            Error::Overflow => f.write_str(
                "exact arithmetic would exceed 128 bits; the model refuses instead of rounding",
            ),
            Error::TooLarge => {
                f.write_str("too many cut sets or intermediate rows for the exact method")
            }
            Error::Negative => f.write_str("exact subtraction would be negative"),
            Error::BadGroup(n) => write!(
                f,
                "beta-factor group {n:?} is malformed (needs at least two distinct member names)"
            ),
            Error::Parse { line, reason } => write!(f, "line {line}: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

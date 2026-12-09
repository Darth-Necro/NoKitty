//! The findings model (`docs/development/ASSESSMENT.md` §3).
//!
//! Every finding carries a stable identifier, the affected asset, evidence, a classification, a severity, a
//! confidence level, the applicable standard, an explanation, remediation guidance and the limits of the
//! inspection. Findings never contain key material, certificate subject names or file contents.

use std::fmt;

/// What kind of statement a finding makes. The variants are deliberately not collapsed: a confirmed weakness,
/// a potential one and a gap in the inspection are different claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Classification {
    /// Established by the inspected bytes alone.
    ConfirmedWeakness,
    /// Depends on context the inspection cannot see (for example how the key is used).
    PotentialWeakness,
    /// Not a weakness; context the reader needs.
    Informational,
    /// The input uses an identifier or structure this version does not classify.
    UnsupportedConfiguration,
    /// A condition could not be determined.
    Unknown,
    /// Part of the input could not be inspected, so the absence of findings there means nothing.
    IncompleteInspection,
}

impl Classification {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedWeakness => "confirmed-weakness",
            Self::PotentialWeakness => "potential-weakness",
            Self::Informational => "informational",
            Self::UnsupportedConfiguration => "unsupported-configuration",
            Self::Unknown => "unknown",
            Self::IncompleteInspection => "incomplete-inspection",
        }
    }
}

/// Impact if the finding is accurate and relevant. Ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Context only.
    Info,
    /// Hygiene or long-horizon issue.
    Low,
    /// Should be fixed in normal maintenance.
    Medium,
    /// Should be fixed promptly.
    High,
}

impl Severity {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// How sure the tool is that the *statement* is accurate (not how bad it is).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Context-dependent or heuristic.
    Low,
    /// Likely, with a stated caveat.
    Medium,
    /// Follows directly from parsed fields.
    High,
}

impl Confidence {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// One assessment finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable identifier (`NKA-...`). Never renumbered or reused (`ASSESSMENT.md` §3.2).
    pub id: &'static str,
    /// The input the finding is about (a path as given, or a redacted label).
    pub asset: String,
    /// Kind of statement.
    pub classification: Classification,
    /// Impact.
    pub severity: Severity,
    /// Certainty of the statement.
    pub confidence: Confidence,
    /// Observed facts, as ordered key/value pairs.
    pub evidence: Vec<(String, String)>,
    /// The standard or policy the finding is measured against.
    pub standard: &'static str,
    /// Why this matters.
    pub explanation: String,
    /// What the owner of the asset can do.
    pub remediation: String,
    /// What this finding does not establish.
    pub limitations: &'static str,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.id, self.severity.as_str(), self.asset)
    }
}

/// Builder shorthand used by the checks.
pub(crate) struct Draft {
    pub(crate) id: &'static str,
    pub(crate) classification: Classification,
    pub(crate) severity: Severity,
    pub(crate) confidence: Confidence,
    pub(crate) standard: &'static str,
    pub(crate) explanation: String,
    pub(crate) remediation: String,
    pub(crate) limitations: &'static str,
}

impl Draft {
    pub(crate) fn finish(self, asset: &str, evidence: Vec<(String, String)>) -> Finding {
        Finding {
            id: self.id,
            asset: asset.to_owned(),
            classification: self.classification,
            severity: self.severity,
            confidence: self.confidence,
            evidence,
            standard: self.standard,
            explanation: self.explanation,
            remediation: self.remediation,
            limitations: self.limitations,
        }
    }
}

pub(crate) fn ev(k: &str, v: impl Into<String>) -> (String, String) {
    (k.to_owned(), v.into())
}

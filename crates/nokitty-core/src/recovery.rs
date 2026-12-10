//! Recovery authorization (`RECOVERY_ENGINE.md`, `TRUST_MANAGEMENT.md`).
//!
//! Core rule: a compromised key contributes nothing to its own replacement.
//! Recovery requires a threshold of independent, pre-registered recovery
//! authorities, none of which is compromised or derives its standing from a
//! compromised key.

/// Key identifier (opaque).
pub type KeyId = u64;

/// A pre-registered recovery authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authority {
    /// Authority identifier.
    pub id: u32,
    /// The authority's own key.
    pub key: KeyId,
    /// The key that authorized this authority's registration, if any.
    /// If that key is compromised, so is this authority's standing.
    pub registered_by: Option<KeyId>,
}

/// Recovery configuration, established BEFORE any compromise.
#[derive(Clone, Debug)]
pub struct Config {
    authorities: Vec<Authority>,
    threshold: usize,
}

/// Configuration or authorization failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryError {
    /// Threshold below 2 (a single party cannot both detect and recover).
    ThresholdTooLow,
    /// Threshold above the number of authorities.
    ThresholdUnreachable,
    /// Duplicate authority id or key.
    DuplicateAuthority,
    /// New anchor is itself compromised.
    CompromisedReplacement,
    /// New anchor reuses a recovery-authority key (purpose separation).
    ReplacementIsRecoveryKey,
    /// Fewer valid approvals than the threshold.
    InsufficientApprovals {
        /// Valid approvals counted.
        valid: usize,
        /// Threshold.
        threshold: usize,
    },
    /// Not enough uncompromised authorities exist: cannot be recovered by
    /// `NoKitty` mechanisms; requires out-of-band re-establishment of trust.
    Unrecoverable,
}

/// Recovery request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Identifier approvals must bind to.
    pub id: u64,
    /// Keys declared compromised.
    pub compromised: Vec<KeyId>,
    /// Proposed replacement trust anchor.
    pub new_anchor: KeyId,
}

/// An approval bound to one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    /// Approving authority.
    pub authority: u32,
    /// Request bound.
    pub request_id: u64,
}

impl Config {
    /// Validate.
    ///
    /// # Errors
    ///
    /// A `RecoveryError` for an invalid threshold or duplicate authorities.
    pub fn new(authorities: Vec<Authority>, threshold: usize) -> Result<Self, RecoveryError> {
        if threshold < 2 {
            return Err(RecoveryError::ThresholdTooLow);
        }
        if threshold > authorities.len() {
            return Err(RecoveryError::ThresholdUnreachable);
        }
        for (i, a) in authorities.iter().enumerate() {
            if authorities[..i]
                .iter()
                .any(|b| b.id == a.id || b.key == a.key)
            {
                return Err(RecoveryError::DuplicateAuthority);
            }
        }
        Ok(Config {
            authorities,
            threshold,
        })
    }

    fn eligible(a: &Authority, compromised: &[KeyId]) -> bool {
        !compromised.contains(&a.key) && !a.registered_by.is_some_and(|k| compromised.contains(&k))
    }

    /// Decide. Deterministic in (config, request, approvals).
    ///
    /// # Errors
    ///
    /// A `RecoveryError` unless an independent quorum of valid approvals is present.
    pub fn authorize(&self, req: &Request, approvals: &[Approval]) -> Result<(), RecoveryError> {
        if req.compromised.contains(&req.new_anchor) {
            return Err(RecoveryError::CompromisedReplacement);
        }
        if self.authorities.iter().any(|a| a.key == req.new_anchor) {
            return Err(RecoveryError::ReplacementIsRecoveryKey);
        }
        let eligible: Vec<&Authority> = self
            .authorities
            .iter()
            .filter(|a| Self::eligible(a, &req.compromised))
            .collect();
        if eligible.len() < self.threshold {
            return Err(RecoveryError::Unrecoverable);
        }
        let mut counted: Vec<u32> = Vec::new();
        for ap in approvals {
            if ap.request_id != req.id || counted.contains(&ap.authority) {
                continue;
            }
            if eligible.iter().any(|a| a.id == ap.authority) {
                counted.push(ap.authority);
            }
        }
        if counted.len() < self.threshold {
            return Err(RecoveryError::InsufficientApprovals {
                valid: counted.len(),
                threshold: self.threshold,
            });
        }
        Ok(())
    }
}

/// Recovery phases (`RECOVERY_ENGINE.md` §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// A compromise has been reported (by a trusted actor, an intelligence record, or an operator).
    Detected,
    /// The affected keys are Compromised and producing operations have stopped. Needs no quorum.
    Contained,
    /// A threshold of recovery authorities has approved a specific replacement.
    Authorized,
    /// The replacement key has been generated and bound.
    ReplacementEstablished,
    /// The replacement has been tested and its binding confirmed by the authorities.
    Verified,
    /// Terminal: recovery is complete.
    Restored,
    /// Terminal: no quorum can be formed; the system stays contained.
    Unrecoverable,
}

/// Legal phase edges. Containment (stop producing with the compromised key)
/// always precedes authorization; Unrecoverable is terminal.
#[must_use]
pub const fn is_edge(from: Phase, to: Phase) -> bool {
    use Phase::{
        Authorized, Contained, Detected, ReplacementEstablished, Restored, Unrecoverable, Verified,
    };
    matches!(
        (from, to),
        (Detected, Contained)
            | (Contained, Authorized | Unrecoverable)
            | (Authorized, ReplacementEstablished)
            | (ReplacementEstablished, Verified)
            | (Verified, Restored)
    )
}

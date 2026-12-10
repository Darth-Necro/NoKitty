//! Migration lifecycle and downgrade gate (`MIGRATION_ENGINE.md`,
//! `DOWNGRADE_RESISTANCE.md`). Architectural model only: "items" are abstract
//! units (a ciphertext to re-encrypt, a signature to re-issue).

use crate::ids::{Algorithm, Family};
use crate::registry::{self, Classification};

/// Configuration a migration moves between. `None` = slot unused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    /// KEM slot.
    pub kem: Option<Algorithm>,
    /// Signature slot.
    pub signature: Option<Algorithm>,
    /// AEAD slot.
    pub aead: Option<Algorithm>,
}

impl Suite {
    fn slots(self) -> [(Family, Option<Algorithm>); 3] {
        [
            (Family::Kem, self.kem),
            (Family::Signature, self.signature),
            (Family::Aead, self.aead),
        ]
    }
    /// Algorithms in use.
    pub fn algorithms(&self) -> impl Iterator<Item = Algorithm> + '_ {
        [self.kem, self.signature, self.aead].into_iter().flatten()
    }
}

/// Why a transition is a downgrade or otherwise invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DowngradeError {
    /// Slot algorithm is of the wrong family.
    WrongFamily(Algorithm),
    /// Slot used in source but dropped in target.
    SlotDropped(Family),
    /// Target algorithm cannot be a migration target at all (Research, Disabled, Unknown).
    IneligibleTarget(Algorithm),
    /// Target classification lower than source.
    ClassificationDecrease(Algorithm),
    /// Target category lower than source.
    CategoryDecrease(Algorithm),
}

/// Not-weaker relation (`DOWNGRADE_RESISTANCE.md` §5). Componentwise: every slot
/// used by `from` is used by `to`, with classification rank and NIST category
/// not lower. Targets must be Approved or `ApprovedRestricted`.
///
/// # Errors
///
/// A `DowngradeError` if any component of `to` is weaker than `from` or not approved.
pub fn check_not_weaker(from: &Suite, to: &Suite) -> Result<(), DowngradeError> {
    for ((fam, f), (_, t)) in from.slots().into_iter().zip(to.slots()) {
        if let Some(t) = t {
            if t.family() != fam {
                return Err(DowngradeError::WrongFamily(t));
            }
            let tc = registry::classification(t);
            if !matches!(
                tc,
                Classification::Approved | Classification::ApprovedRestricted
            ) {
                return Err(DowngradeError::IneligibleTarget(t));
            }
        }
        match (f, t) {
            (Some(_), None) => return Err(DowngradeError::SlotDropped(fam)),
            (Some(f), Some(t)) => {
                let fr = registry::classification(f).rank().unwrap_or(0);
                let tr = registry::classification(t).rank().unwrap_or(0);
                if tr < fr {
                    return Err(DowngradeError::ClassificationDecrease(t));
                }
                if t.security_category().unwrap_or(0) < f.security_category().unwrap_or(0) {
                    return Err(DowngradeError::CategoryDecrease(t));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Migration kinds are distinct operations with distinct preconditions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Replace the provider behind an algorithm (for example OpenSSL 3.5 to 4.1).
    ProviderReplacement,
    /// Replace one algorithm with another (for example ML-DSA to SLH-DSA).
    AlgorithmReplacement,
    /// Replace a key with a new key of the same algorithm.
    KeyRotation,
    /// Re-encrypt protected data under a new key or algorithm. Not listed in
    /// `MIGRATION_ENGINE.md` §2.
    ReEncryption,
    /// Re-sign artifacts under a new key or algorithm. Not listed in `MIGRATION_ENGINE.md` §2.
    ReSigning,
    /// Replace a trust anchor. Not listed in `MIGRATION_ENGINE.md` §2.
    TrustAnchorReplacement,
    /// Move a protocol or construction to a new version. Not listed in `MIGRATION_ENGINE.md` §2.
    ProtocolMigration,
}

/// Lifecycle phases (`MIGRATION_ENGINE.md` §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// The migration has been proposed.
    Proposed,
    /// The affected items have been inventoried.
    ImpactAssessed,
    /// The target is eligible, not compromised, and not weaker (or flagged for an exception).
    ReplacementValidated,
    /// A bound, non-replayable authorization has been accepted.
    Authorized,
    /// New keys have been generated and activated.
    KeysEstablished,
    /// The transition is prepared; no item has been executed yet.
    TransitionPrepared,
    /// Per-item operations are running; each is idempotent.
    Executing,
    /// Every item has been re-validated under the target suite.
    Verified,
    /// The old keys have been moved to Retired. Rollback is no longer possible.
    PreviousRetired,
    /// Terminal: the migration is complete.
    Completed,
    /// Side exit: a step failed; resumable from the phase recorded at failure.
    Failed,
    /// Terminal side exit: abandoned before any item was executed.
    Aborted,
    /// Terminal side exit: returned to an uncompromised, eligible source before retirement.
    RolledBack,
}

/// Authorization record, issued by a migration authority over exactly
/// (migration id, sequence, from, to). Authentication of the record itself is
/// a signature (v0.2+); this model checks binding and freshness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authorization {
    /// Migration the record authorizes.
    pub migration_id: u64,
    /// Strictly increasing per ledger (replay protection).
    pub sequence: u64,
    /// Bound source.
    pub from: Suite,
    /// Bound target.
    pub to: Suite,
    /// Issuer.
    pub authority: u32,
    /// Explicitly authorizes a not-weaker violation (compatibility exception).
    pub downgrade_exception: bool,
}

/// Persistent migration state shared across migrations (monotonic).
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    /// Highest accepted authorization sequence.
    pub last_sequence: u64,
    /// Authorities allowed to authorize migrations.
    pub authorities: Vec<u32>,
    /// Algorithms declared compromised; never reactivated (NK-INV-014).
    pub compromised: Vec<Algorithm>,
}

/// Migration failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationError {
    /// Operation not legal in the current phase.
    WrongPhase(Phase),
    /// Downgrade without exception.
    Downgrade(DowngradeError),
    /// Authorization bound to a different migration or suites.
    AuthorizationMismatch,
    /// Authorization sequence not fresh (replay / rollback).
    Replay,
    /// Unknown authority.
    UnknownAuthority,
    /// Target uses a compromised algorithm.
    CompromisedTarget,
    /// Rollback target compromised or no longer eligible.
    RollbackForbidden,
    /// Not every item processed.
    Incomplete,
    /// Item index out of range.
    NoSuchItem,
}

/// One migration.
#[derive(Clone, Debug)]
pub struct Migration {
    /// Identifier.
    pub id: u64,
    /// Kind.
    pub kind: Kind,
    /// Source configuration.
    pub from: Suite,
    /// Target configuration.
    pub to: Suite,
    phase: Phase,
    failed_at: Option<Phase>,
    done: Vec<bool>,
    exception: bool,
}

impl Migration {
    /// Propose.
    #[must_use]
    pub fn propose(id: u64, kind: Kind, from: Suite, to: Suite, items: usize) -> Self {
        Migration {
            id,
            kind,
            from,
            to,
            phase: Phase::Proposed,
            failed_at: None,
            done: vec![false; items],
            exception: false,
        }
    }
    /// Current phase.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.phase
    }
    fn step(&mut self, expect: Phase, next: Phase) -> Result<(), MigrationError> {
        if self.phase != expect {
            return Err(MigrationError::WrongPhase(self.phase));
        }
        self.phase = next;
        Ok(())
    }
    /// Impact assessed (inventory of affected items fixed).
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn assess(&mut self) -> Result<(), MigrationError> {
        self.step(Phase::Proposed, Phase::ImpactAssessed)
    }
    /// Replacement validated: target is eligible; downgrade recorded for the
    /// authorization step to accept or refuse.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn validate(&mut self, ledger: &Ledger) -> Result<(), MigrationError> {
        if self.phase != Phase::ImpactAssessed {
            return Err(MigrationError::WrongPhase(self.phase));
        }
        if self
            .to
            .algorithms()
            .any(|a| ledger.compromised.contains(&a))
        {
            return Err(MigrationError::CompromisedTarget);
        }
        match check_not_weaker(&self.from, &self.to) {
            Ok(()) => {}
            // Ineligible targets and family errors are never excusable.
            Err(
                e @ (DowngradeError::IneligibleTarget(_)
                | DowngradeError::WrongFamily(_)
                | DowngradeError::SlotDropped(_)),
            ) => return Err(MigrationError::Downgrade(e)),
            Err(_) => self.exception = true, // requires explicit exception at authorization
        }
        self.phase = Phase::ReplacementValidated;
        Ok(())
    }
    /// Authorize with a fresh, bound record.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn authorize(
        &mut self,
        ledger: &mut Ledger,
        a: &Authorization,
    ) -> Result<(), MigrationError> {
        if self.phase != Phase::ReplacementValidated {
            return Err(MigrationError::WrongPhase(self.phase));
        }
        if a.migration_id != self.id || a.from != self.from || a.to != self.to {
            return Err(MigrationError::AuthorizationMismatch);
        }
        if !ledger.authorities.contains(&a.authority) {
            return Err(MigrationError::UnknownAuthority);
        }
        if a.sequence <= ledger.last_sequence {
            return Err(MigrationError::Replay);
        }
        if self.exception
            && !a.downgrade_exception
            && let Err(d) = check_not_weaker(&self.from, &self.to)
        {
            return Err(MigrationError::Downgrade(d));
        }
        ledger.last_sequence = a.sequence;
        self.phase = Phase::Authorized;
        Ok(())
    }
    /// Replacement keys established.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn establish_keys(&mut self) -> Result<(), MigrationError> {
        self.step(Phase::Authorized, Phase::KeysEstablished)
    }
    /// Transition prepared (old artifacts retained until `PreviousRetired`).
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn prepare(&mut self) -> Result<(), MigrationError> {
        self.step(Phase::KeysEstablished, Phase::TransitionPrepared)
    }
    /// Process one item; idempotent (re-processing a done item is a no-op).
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn execute_item(&mut self, i: usize) -> Result<(), MigrationError> {
        match self.phase {
            Phase::TransitionPrepared => self.phase = Phase::Executing,
            Phase::Executing => {}
            p => return Err(MigrationError::WrongPhase(p)),
        }
        *self.done.get_mut(i).ok_or(MigrationError::NoSuchItem)? = true;
        Ok(())
    }
    /// Verify: all items processed under the target.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn verify(&mut self) -> Result<(), MigrationError> {
        if !matches!(self.phase, Phase::Executing | Phase::TransitionPrepared) {
            return Err(MigrationError::WrongPhase(self.phase));
        }
        if self.done.iter().any(|d| !d) {
            return Err(MigrationError::Incomplete);
        }
        self.phase = Phase::Verified;
        Ok(())
    }
    /// Retire the previous mechanism (only after verification: no data loss).
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn retire_previous(&mut self) -> Result<(), MigrationError> {
        self.step(Phase::Verified, Phase::PreviousRetired)
    }
    /// Complete.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn complete(&mut self) -> Result<(), MigrationError> {
        self.step(Phase::PreviousRetired, Phase::Completed)
    }
    /// Record a failure. Item state is preserved; protection of each item is
    /// either the source or the target suite, never anything weaker.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn fail(&mut self) -> Result<(), MigrationError> {
        if matches!(
            self.phase,
            Phase::Completed | Phase::Failed | Phase::Aborted | Phase::RolledBack
        ) {
            return Err(MigrationError::WrongPhase(self.phase));
        }
        self.failed_at = Some(self.phase);
        self.phase = Phase::Failed;
        Ok(())
    }
    /// Resume after failure at the phase where it failed.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn resume(&mut self) -> Result<(), MigrationError> {
        match (self.phase, self.failed_at) {
            (Phase::Failed, Some(p)) => {
                self.phase = p;
                self.failed_at = None;
                Ok(())
            }
            _ => Err(MigrationError::WrongPhase(self.phase)),
        }
    }
    /// Abort before execution begins.
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn abort(&mut self) -> Result<(), MigrationError> {
        // Abort is only for migrations that changed nothing yet. A migration
        // that failed while executing must be resumed or rolled back, never
        // abandoned in a partially migrated state.
        let effective = if self.phase == Phase::Failed {
            self.failed_at.unwrap_or(Phase::Proposed)
        } else {
            self.phase
        };
        if effective > Phase::TransitionPrepared {
            return Err(MigrationError::WrongPhase(self.phase));
        }
        self.phase = Phase::Aborted;
        Ok(())
    }
    /// Roll back to the source suite. Forbidden once the previous mechanism is
    /// retired, and forbidden if any source algorithm is compromised or no
    /// longer Approved/ApprovedRestricted (rollback never reactivates a
    /// compromised mechanism to restore availability).
    ///
    /// # Errors
    ///
    /// A `MigrationError` if the migration is not in the required phase or a rule of `MIGRATION_ENGINE.md` §3 fails.
    pub fn rollback(&mut self, ledger: &Ledger) -> Result<(), MigrationError> {
        let p = if self.phase == Phase::Failed {
            self.failed_at.unwrap_or(Phase::Proposed)
        } else {
            self.phase
        };
        if !matches!(
            p,
            Phase::TransitionPrepared | Phase::Executing | Phase::Verified
        ) {
            return Err(MigrationError::WrongPhase(self.phase));
        }
        let source_ok = self.from.algorithms().all(|a| {
            !ledger.compromised.contains(&a)
                && matches!(
                    registry::classification(a),
                    Classification::Approved | Classification::ApprovedRestricted
                )
        });
        if !source_ok {
            return Err(MigrationError::RollbackForbidden);
        }
        self.phase = Phase::RolledBack;
        Ok(())
    }
}

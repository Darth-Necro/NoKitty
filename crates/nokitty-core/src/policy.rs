//! Deterministic cryptographic authorization engine.
//! Normative source: `specifications/POLICY_ENGINE.md`.
//!
//! `evaluate` is a pure function of (validated policy, request). It reads no
//! clock, no environment, no files, no randomness. Time, when relevant, is an
//! explicit input (NK-ARCH-004).

use crate::ids::{Algorithm, Direction, Family, Operation};
use crate::key_lifecycle::KeyState;
use crate::registry::{self, Classification};

/// Provider identifier, e.g. `"openssl"`, `"liboqs"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProviderId(pub &'static str);

/// Provider classification (`PROVIDER_CONTRACT.md` §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProviderClass {
    /// May serve Operational-mode policies.
    Operational,
    /// May serve only Research-mode policies.
    Research,
}

/// Semantic version of a provider implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u32, pub u32, pub u32);

/// What a provider reports about itself. Reported capability != authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderDescriptor {
    /// Identifier.
    pub id: ProviderId,
    /// Implementation version (e.g. OpenSSL library version at runtime).
    pub version: Version,
    /// Classification.
    pub class: ProviderClass,
    /// Reported (algorithm, operation) capabilities.
    pub capabilities: Vec<(Algorithm, Operation)>,
}

impl ProviderDescriptor {
    /// Does the provider report this capability?
    #[must_use]
    pub fn supports(&self, a: Algorithm, o: Operation) -> bool {
        self.capabilities.contains(&(a, o))
    }
}

/// Policy mode. Operational and Research are disjoint worlds (NK-ARCH-009).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Ordinary cryptography.
    Operational,
    /// Research laboratory only.
    Research,
}

/// Rule effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Permit.
    Allow,
    /// Forbid. Deny overrides Allow.
    Deny,
}

/// A policy rule. Rules always name a concrete algorithm (no wildcards) so a
/// newly added registry entry can never become authorized implicitly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Effect.
    pub effect: Effect,
    /// Algorithm the rule names.
    pub algorithm: Algorithm,
    /// Operations the rule covers (non-empty).
    pub operations: Vec<Operation>,
}

/// Half-open version interval `[min, max_exclusive)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionRange {
    /// Inclusive lower bound.
    pub min: Version,
    /// Exclusive upper bound.
    pub max_exclusive: Version,
}

impl VersionRange {
    /// Membership test.
    #[must_use]
    pub fn contains(&self, v: Version) -> bool {
        self.min <= v && v < self.max_exclusive
    }
}

/// Provider authorization requirement: identity, class and an explicit
/// allowlist of accepted release lines. Versions outside every range (older,
/// end-of-life, or newer and not yet evaluated) are rejected (fail closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderRequirement {
    /// Provider.
    pub id: ProviderId,
    /// Class the provider must report.
    pub class: ProviderClass,
    /// Accepted version ranges (non-empty).
    pub accepted: &'static [VersionRange],
}

/// Unvalidated policy document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDocument {
    /// Stable identifier of the policy lineage.
    pub id: String,
    /// Monotonic version within the lineage.
    pub version: u64,
    /// Mode.
    pub mode: Mode,
    /// Minimum NIST category for algorithms that have one (1..=5).
    pub min_category: u8,
    /// Authorized providers, in deterministic binding order.
    pub providers: Vec<ProviderRequirement>,
    /// Rules.
    pub rules: Vec<Rule>,
    /// Permit `Seal` with symmetric keys imported from outside `NoKitty`, whose
    /// prior invocation count `NoKitty` cannot know (`AUTHENTICATED_ENCRYPTION.md` §5).
    pub allow_seal_with_imported_symmetric_key: bool,
    /// Optional expiry (seconds since Unix epoch, exclusive).
    pub not_after: Option<u64>,
}

/// Policy validation failure: the document is rejected as a whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Empty identifier.
    EmptyId,
    /// `min_category` outside 1..=5.
    MinCategoryOutOfRange,
    /// No provider listed.
    NoProviders,
    /// Same provider listed twice.
    DuplicateProvider(ProviderId),
    /// Provider requirement with no accepted version range.
    NoAcceptedVersions(ProviderId),
    /// Research provider in an Operational policy, or Operational provider in a
    /// Research policy.
    ProviderClassModeMismatch(ProviderId),
    /// A rule with an empty operation list.
    EmptyRule(Algorithm),
    /// Rule names an operation that does not apply to the algorithm family.
    InapplicableOperation(Algorithm, Operation),
    /// Same (algorithm, operation) both allowed and denied: ambiguous.
    ConflictingRules(Algorithm, Operation),
    /// Same (algorithm, operation, effect) twice.
    DuplicateRule(Algorithm, Operation),
    /// Allow for a Disabled/Unknown algorithm.
    AllowsNonExecutable(Algorithm),
    /// Allow for a `ResearchOnly` algorithm in an Operational policy.
    ResearchAlgorithmInOperationalPolicy(Algorithm),
    /// Allow of a producing/key-management operation for a legacy algorithm.
    ProducingOperationForLegacy(Algorithm, Operation),
    /// A named default is of the wrong family, or this policy does not authorize every operation the
    /// default is used for (see [`PolicyDefaults`]).
    InvalidDefault(Algorithm),
}

/// Named defaults that a policy publishes (`PUBLIC_API.md` §4 rule 3): a caller who does not choose an
/// algorithm reads one of these and passes it explicitly. The defaults are never consulted by
/// [`Policy::evaluate`], so there is still no implicit or "best available" selection; they only make the
/// policy author's choice visible and versioned with the policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyDefaults {
    /// Default KEM. Must be a KEM this policy authorizes for `GenerateKey`, `Encapsulate` and
    /// `Decapsulate`.
    pub kem: Option<Algorithm>,
    /// Default signature algorithm. Must be one this policy authorizes for `GenerateKey`, `Sign` and
    /// `Verify`.
    pub signature: Option<Algorithm>,
}

/// Validated, immutable policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    doc: PolicyDocument,
    defaults: PolicyDefaults,
}

/// Key facts relevant to authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyContext {
    /// Algorithm the key was created for (bound at creation, immutable).
    pub algorithm: Algorithm,
    /// Lifecycle state.
    pub state: KeyState,
    /// Where the key came from.
    pub origin: KeyOrigin,
}

/// Key origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOrigin {
    /// Generated by `NoKitty` in this process.
    Generated,
    /// Imported from an encoding.
    Imported,
}

/// An authorization request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<'a> {
    /// Requested algorithm (from the caller's typed API, never from untrusted metadata).
    pub algorithm: Algorithm,
    /// Requested operation.
    pub operation: Operation,
    /// The provider bound to this algorithm.
    pub provider: &'a ProviderDescriptor,
    /// Key, if the operation uses one.
    pub key: Option<KeyContext>,
    /// Current time, required iff the policy has `not_after`.
    pub now: Option<u64>,
}

/// Why a request was denied. Every variant maps to a non-success error kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// Policy has an expiry and no time was supplied.
    TimeRequired,
    /// Policy expired.
    PolicyExpired,
    /// Operation is meaningless for the family.
    OperationNotApplicable,
    /// Registry: Disabled or Unknown.
    AlgorithmNotExecutable(Classification),
    /// Registry: `ResearchOnly` outside Research mode.
    ResearchOnlyAlgorithm,
    /// Registry: legacy/deprecated algorithm used for a non-consuming operation.
    LegacyAlgorithmProducing,
    /// Provider not listed in policy.
    ProviderNotAuthorized,
    /// Provider class does not match the listed requirement or the mode.
    ProviderClassMismatch,
    /// Provider version below the minimum.
    ProviderVersionRejected,
    /// Authorized but the bound provider cannot do it. NOT a reason to try
    /// another provider (no silent substitution).
    ProviderLacksCapability,
    /// Category below policy minimum.
    BelowMinimumCategory,
    /// A Deny rule matched.
    ExplicitDeny,
    /// No Allow rule matched (default deny).
    NoApplicableRule,
    /// Key belongs to a different algorithm.
    KeyAlgorithmMismatch,
    /// Lifecycle state forbids the operation.
    KeyStateForbids(KeyState),
    /// Operation requires a key and none was given (or vice versa).
    KeyPresenceMismatch,
    /// Seal with an imported symmetric key without explicit allowance.
    ImportedSymmetricKeySealForbidden,
}

/// Proof that `evaluate` allowed a specific request. Fields are private and
/// there is no public constructor: only this module can issue a grant, so a
/// provider cannot be invoked through the contract without one (NK-INV-002).
///
/// A grant cannot be built by struct literal:
///
/// ```compile_fail
/// use nokitty_core::policy::{Grant, OPENSSL};
/// use nokitty_core::ids::{Algorithm, Operation};
/// let _g = Grant {
///     policy_id: String::new(),
///     policy_version: 1,
///     algorithm: Algorithm::MlKem768,
///     operation: Operation::Encapsulate,
///     provider: OPENSSL,
/// };
/// ```
///
/// A grant is not `Clone`, so one authorization cannot be replayed:
///
/// ```compile_fail
/// use nokitty_core::policy::Grant;
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<Grant>();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Grant {
    policy_id: String,
    policy_version: u64,
    algorithm: Algorithm,
    operation: Operation,
    provider: ProviderId,
}

impl Grant {
    /// Policy identifier that issued the grant.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }
    /// Policy version that issued the grant.
    #[must_use]
    pub fn policy_version(&self) -> u64 {
        self.policy_version
    }
    /// Authorized algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
    /// Authorized operation.
    #[must_use]
    pub fn operation(&self) -> Operation {
        self.operation
    }
    /// Provider the grant is bound to.
    #[must_use]
    pub fn provider(&self) -> ProviderId {
        self.provider
    }
    /// Provider-side check: does this grant cover exactly this invocation?
    #[must_use]
    pub fn covers(&self, provider: ProviderId, algorithm: Algorithm, operation: Operation) -> bool {
        self.provider == provider && self.algorithm == algorithm && self.operation == operation
    }
}

/// Outcome of evaluation.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Allowed.
    Allow(Grant),
    /// Denied.
    Deny(DenyReason),
}

fn needs_key(op: Operation) -> bool {
    !matches!(
        op,
        Operation::GenerateKey
            | Operation::ImportPublicKey
            | Operation::ImportPrivateKey
            | Operation::Digest
    )
}

impl Policy {
    /// Validate a document. Every structural ambiguity is a hard error.
    ///
    /// # Errors
    ///
    /// A `PolicyError` for every structural ambiguity (`POLICY_ENGINE.md` §3).
    pub fn new(doc: PolicyDocument) -> Result<Policy, PolicyError> {
        if doc.id.is_empty() {
            return Err(PolicyError::EmptyId);
        }
        if !(1..=5).contains(&doc.min_category) {
            return Err(PolicyError::MinCategoryOutOfRange);
        }
        if doc.providers.is_empty() {
            return Err(PolicyError::NoProviders);
        }
        for (i, p) in doc.providers.iter().enumerate() {
            if doc.providers[..i].iter().any(|q| q.id == p.id) {
                return Err(PolicyError::DuplicateProvider(p.id));
            }
            if p.accepted.is_empty() {
                return Err(PolicyError::NoAcceptedVersions(p.id));
            }
            let ok = matches!(
                (doc.mode, p.class),
                (Mode::Operational, ProviderClass::Operational)
                    | (Mode::Research, ProviderClass::Research)
            );
            if !ok {
                return Err(PolicyError::ProviderClassModeMismatch(p.id));
            }
        }
        let mut seen: Vec<(Algorithm, Operation, Effect)> = Vec::new();
        for r in &doc.rules {
            if r.operations.is_empty() {
                return Err(PolicyError::EmptyRule(r.algorithm));
            }
            let class = registry::classification(r.algorithm);
            for &op in &r.operations {
                if !op.applies_to(r.algorithm.family()) {
                    return Err(PolicyError::InapplicableOperation(r.algorithm, op));
                }
                if seen.contains(&(r.algorithm, op, r.effect)) {
                    return Err(PolicyError::DuplicateRule(r.algorithm, op));
                }
                let opposite = match r.effect {
                    Effect::Allow => Effect::Deny,
                    Effect::Deny => Effect::Allow,
                };
                if seen.contains(&(r.algorithm, op, opposite)) {
                    return Err(PolicyError::ConflictingRules(r.algorithm, op));
                }
                seen.push((r.algorithm, op, r.effect));
                if r.effect == Effect::Allow {
                    match class {
                        Classification::Disabled | Classification::Unknown => {
                            return Err(PolicyError::AllowsNonExecutable(r.algorithm));
                        }
                        Classification::ResearchOnly if doc.mode == Mode::Operational => {
                            return Err(PolicyError::ResearchAlgorithmInOperationalPolicy(
                                r.algorithm,
                            ));
                        }
                        Classification::LegacyReadOnly | Classification::Deprecated
                            if op.direction() != Direction::Consuming =>
                        {
                            return Err(PolicyError::ProducingOperationForLegacy(r.algorithm, op));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(Policy {
            doc,
            defaults: PolicyDefaults::default(),
        })
    }

    /// The validated document.
    #[must_use]
    pub fn document(&self) -> &PolicyDocument {
        &self.doc
    }

    /// Attach named defaults. Each default must belong to the right family and be authorized by this
    /// policy, apart from provider checks, for every operation it is used for.
    ///
    /// # Errors
    ///
    /// [`PolicyError::InvalidDefault`] naming the first default that fails.
    pub fn with_defaults(mut self, defaults: PolicyDefaults) -> Result<Policy, PolicyError> {
        let checks: [(Option<Algorithm>, Family, &[Operation]); 2] = [
            (
                defaults.kem,
                Family::Kem,
                &[
                    Operation::GenerateKey,
                    Operation::Encapsulate,
                    Operation::Decapsulate,
                ],
            ),
            (
                defaults.signature,
                Family::Signature,
                &[Operation::GenerateKey, Operation::Sign, Operation::Verify],
            ),
        ];
        for (alg, family, ops) in checks {
            if let Some(a) = alg
                && (a.family() != family || !ops.iter().all(|&op| self.rules_permit(a, op)))
            {
                return Err(PolicyError::InvalidDefault(a));
            }
        }
        self.defaults = defaults;
        Ok(self)
    }

    /// The policy's named default KEM, if it declares one.
    #[must_use]
    pub fn default_kem(&self) -> Option<Algorithm> {
        self.defaults.kem
    }

    /// The policy's named default signature algorithm, if it declares one.
    #[must_use]
    pub fn default_signature(&self) -> Option<Algorithm> {
        self.defaults.signature
    }

    /// Gates G1, G2, G4 and G5 of [`Policy::evaluate`] (everything that does not depend on a provider,
    /// a key or the clock).
    fn rules_permit(&self, alg: Algorithm, op: Operation) -> bool {
        let d = &self.doc;
        if !op.applies_to(alg.family()) {
            return false;
        }
        match registry::classification(alg) {
            Classification::Disabled | Classification::Unknown => return false,
            Classification::ResearchOnly if d.mode != Mode::Research => return false,
            Classification::LegacyReadOnly | Classification::Deprecated
                if op.direction() != Direction::Consuming =>
            {
                return false;
            }
            _ => {}
        }
        if alg.security_category().is_some_and(|c| c < d.min_category) {
            return false;
        }
        let matches = |e: Effect| {
            d.rules
                .iter()
                .any(|r| r.effect == e && r.algorithm == alg && r.operations.contains(&op))
        };
        !matches(Effect::Deny) && matches(Effect::Allow)
    }

    /// Deterministic evaluation. Gate order is normative (`POLICY_ENGINE.md` §5).
    #[must_use]
    pub fn evaluate(&self, req: &Request<'_>) -> Decision {
        use Decision::Deny;
        let d = &self.doc;
        let alg = req.algorithm;
        let op = req.operation;

        // G0 validity window
        if let Some(na) = d.not_after {
            match req.now {
                None => return Deny(DenyReason::TimeRequired),
                Some(now) if now >= na => return Deny(DenyReason::PolicyExpired),
                _ => {}
            }
        }
        // G1 applicability
        if !op.applies_to(alg.family()) {
            return Deny(DenyReason::OperationNotApplicable);
        }
        // G2 registry classification (defense in depth; validation already
        // rejects most of these as rules)
        let class = registry::classification(alg);
        match class {
            Classification::Disabled | Classification::Unknown => {
                return Deny(DenyReason::AlgorithmNotExecutable(class));
            }
            Classification::ResearchOnly if d.mode != Mode::Research => {
                return Deny(DenyReason::ResearchOnlyAlgorithm);
            }
            Classification::LegacyReadOnly | Classification::Deprecated
                if op.direction() != Direction::Consuming =>
            {
                return Deny(DenyReason::LegacyAlgorithmProducing);
            }
            _ => {}
        }
        // G3 provider authorization (identity, class, version)
        let Some(reqmt) = d.providers.iter().find(|p| p.id == req.provider.id) else {
            return Deny(DenyReason::ProviderNotAuthorized);
        };
        if req.provider.class != reqmt.class {
            return Deny(DenyReason::ProviderClassMismatch);
        }
        if !reqmt
            .accepted
            .iter()
            .any(|r| r.contains(req.provider.version))
        {
            return Deny(DenyReason::ProviderVersionRejected);
        }
        // G4 minimum category (asymmetric families only)
        if let Some(cat) = alg.security_category()
            && cat < d.min_category
        {
            return Deny(DenyReason::BelowMinimumCategory);
        }
        // G5 rules: deny overrides allow; default deny
        let matches = |e: Effect| {
            d.rules
                .iter()
                .any(|r| r.effect == e && r.algorithm == alg && r.operations.contains(&op))
        };
        if matches(Effect::Deny) {
            return Deny(DenyReason::ExplicitDeny);
        }
        if !matches(Effect::Allow) {
            return Deny(DenyReason::NoApplicableRule);
        }
        // G6 key gate
        match (needs_key(op), req.key) {
            (true, None) | (false, Some(_)) => return Deny(DenyReason::KeyPresenceMismatch),
            (true, Some(k)) => {
                if k.algorithm != alg {
                    return Deny(DenyReason::KeyAlgorithmMismatch);
                }
                if !k.state.permits(op) {
                    return Deny(DenyReason::KeyStateForbids(k.state));
                }
                if alg.family() == Family::Aead
                    && op == Operation::Seal
                    && k.origin == KeyOrigin::Imported
                    && !d.allow_seal_with_imported_symmetric_key
                {
                    return Deny(DenyReason::ImportedSymmetricKeySealForbidden);
                }
            }
            (false, None) => {}
        }
        // G7 capability: authorized but unsupported is an error, never a fallback
        if !req.provider.supports(alg, op) {
            return Deny(DenyReason::ProviderLacksCapability);
        }
        Decision::Allow(Grant {
            policy_id: d.id.clone(),
            policy_version: d.version,
            algorithm: alg,
            operation: op,
            provider: req.provider.id,
        })
    }
}

/// The OpenSSL provider identifier.
pub const OPENSSL: ProviderId = ProviderId("openssl");
/// The liboqs research provider identifier.
pub const LIBOQS: ProviderId = ProviderId("liboqs");
/// Accepted OpenSSL release lines for registry v0.1 (`PROVIDER_CONTRACT.md` §3):
/// 3.5 LTS (first line with FIPS 203/204/205 in the default provider; 3.5.0
/// released 2025-04-08) and 4.0/4.1. 3.6 is excluded (end of life 2026-11-01).
/// Lines released after this table was written are rejected until evaluated.
pub const OPENSSL_ACCEPTED: &[VersionRange] = &[
    VersionRange {
        min: Version(3, 5, 0),
        max_exclusive: Version(3, 6, 0),
    },
    VersionRange {
        min: Version(4, 0, 0),
        max_exclusive: Version(4, 2, 0),
    },
];

/// Built-in default operational policy `nokitty-default` v1.
///
/// # Panics
///
/// Never in practice: the document is a compile-time constant of the registry, and the
/// test `default_policy_validates` proves that it passes [`Policy::new`].
#[must_use]
#[allow(
    clippy::expect_used,
    reason = "constant input, validated by the default_policy_validates test"
)]
pub fn default_operational() -> Policy {
    let rules = registry::V0_1
        .iter()
        .filter(|e| e.in_default_policy)
        .map(|e| Rule {
            effect: Effect::Allow,
            algorithm: e.algorithm,
            operations: Operation::ALL
                .iter()
                .copied()
                .filter(|o| o.applies_to(e.algorithm.family()))
                .collect(),
        })
        .collect();
    Policy::new(PolicyDocument {
        id: "nokitty-default".into(),
        version: 1,
        mode: Mode::Operational,
        min_category: 3,
        providers: vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        rules,
        allow_seal_with_imported_symmetric_key: false,
        not_after: None,
    })
    .and_then(|p| {
        p.with_defaults(PolicyDefaults {
            kem: Some(Algorithm::MlKem768),
            signature: Some(Algorithm::MlDsa65),
        })
    })
    .expect("built-in default policy must validate")
}

/// Algorithms authorized by the built-in `nokitty-strict` v1 profile (`POLICY_ENGINE.md` §8).
pub const STRICT_ALGORITHMS: [Algorithm; 8] = [
    Algorithm::MlKem1024,
    Algorithm::MlDsa87,
    Algorithm::Aes256Gcm,
    Algorithm::Sha384,
    Algorithm::Sha512,
    Algorithm::Sha3_512,
    Algorithm::HkdfSha384,
    Algorithm::HkdfSha512,
];

/// Built-in strict operational policy `nokitty-strict` v1 (`POLICY_ENGINE.md` §8): as the default
/// profile, but `min_category = 5` and only the algorithms in [`STRICT_ALGORITHMS`]. It is a separate
/// lineage, so `PolicyStore::install` refuses to replace one profile with the other.
///
/// # Panics
///
/// Never in practice: the document is a compile-time constant, and the test
/// `strict_policy_validates` proves that it passes [`Policy::new`].
#[must_use]
#[allow(
    clippy::expect_used,
    reason = "constant input, validated by the strict_policy_validates test"
)]
pub fn strict_operational() -> Policy {
    let rules = STRICT_ALGORITHMS
        .iter()
        .map(|&a| Rule {
            effect: Effect::Allow,
            algorithm: a,
            operations: Operation::ALL
                .iter()
                .copied()
                .filter(|o| o.applies_to(a.family()))
                .collect(),
        })
        .collect();
    Policy::new(PolicyDocument {
        id: "nokitty-strict".into(),
        version: 1,
        mode: Mode::Operational,
        min_category: 5,
        providers: vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        rules,
        allow_seal_with_imported_symmetric_key: false,
        not_after: None,
    })
    .and_then(|p| {
        p.with_defaults(PolicyDefaults {
            kem: Some(Algorithm::MlKem1024),
            signature: Some(Algorithm::MlDsa87),
        })
    })
    .expect("built-in strict policy must validate")
}

/// Holds the active policy; enforces monotonic, lineage-preserving,
/// mode-preserving replacement (`DOWNGRADE_RESISTANCE.md` §4.3).
#[derive(Debug)]
pub struct PolicyStore {
    active: Policy,
}

/// Policy replacement failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// Different policy lineage.
    LineageMismatch,
    /// Version not strictly greater (rollback / replay).
    NonMonotonicVersion {
        /// Active version.
        active: u64,
        /// Offered version.
        offered: u64,
    },
    /// Attempt to change Operational <-> Research.
    ModeChange,
}

impl PolicyStore {
    /// Start with a validated policy.
    #[must_use]
    pub fn new(p: Policy) -> Self {
        PolicyStore { active: p }
    }
    /// Active policy.
    #[must_use]
    pub fn active(&self) -> &Policy {
        &self.active
    }
    /// Replace the active policy. The caller is responsible for having
    /// authenticated `next` (v0.2+: ML-DSA signature by the policy authority).
    ///
    /// # Errors
    ///
    /// `LineageMismatch`, `NonMonotonicVersion` (not strictly greater: rollback or replay), or
    /// `ModeChange` (Operational and Research never convert into each other).
    pub fn install(&mut self, next: Policy) -> Result<(), InstallError> {
        let a = &self.active.doc;
        let n = &next.doc;
        if a.id != n.id {
            return Err(InstallError::LineageMismatch);
        }
        if n.mode != a.mode {
            return Err(InstallError::ModeChange);
        }
        if n.version <= a.version {
            return Err(InstallError::NonMonotonicVersion {
                active: a.version,
                offered: n.version,
            });
        }
        self.active = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_capability_openssl() -> ProviderDescriptor {
        let mut capabilities = Vec::new();
        for a in Algorithm::ALL {
            for o in Operation::ALL {
                if o.applies_to(a.family()) {
                    capabilities.push((a, o));
                }
            }
        }
        ProviderDescriptor {
            id: OPENSSL,
            version: Version(3, 5, 10),
            class: ProviderClass::Operational,
            capabilities,
        }
    }

    /// The default document plus explicit allow rules for the category-1 parameter sets, which
    /// `min_category = 3` must still refuse (G4 before G5).
    fn restricted_allowed_below_minimum() -> Policy {
        let mut doc = default_operational().document().clone();
        doc.id = "test-below-minimum".into();
        for a in [Algorithm::MlKem512, Algorithm::MlDsa44] {
            doc.rules.push(Rule {
                effect: Effect::Allow,
                algorithm: a,
                operations: Operation::ALL
                    .iter()
                    .copied()
                    .filter(|o| o.applies_to(a.family()))
                    .collect(),
            });
        }
        Policy::new(doc).unwrap()
    }

    #[test]
    fn rules_permit_agrees_with_evaluate_on_every_pair() {
        // The provider-free gate used to validate defaults must not drift from `evaluate`: with a
        // full-capability accepted provider and an active generated key, the two agree exactly.
        let desc = full_capability_openssl();
        for p in [
            default_operational(),
            strict_operational(),
            restricted_allowed_below_minimum(),
        ] {
            let mut allowed = 0;
            for a in Algorithm::ALL {
                for op in Operation::ALL {
                    let key = needs_key(op).then_some(KeyContext {
                        algorithm: a,
                        state: KeyState::Active,
                        origin: KeyOrigin::Generated,
                    });
                    let eval = matches!(
                        p.evaluate(&Request {
                            algorithm: a,
                            operation: op,
                            provider: &desc,
                            key,
                            now: None,
                        }),
                        Decision::Allow(_)
                    );
                    assert_eq!(p.rules_permit(a, op), eval, "{:?} {a:?} {op:?}", p.doc.id);
                    allowed += usize::from(eval);
                }
            }
            assert!(allowed > 0);
        }
    }

    #[test]
    fn built_in_profiles_publish_named_defaults() {
        let d = default_operational();
        assert_eq!(d.default_kem(), Some(Algorithm::MlKem768));
        assert_eq!(d.default_signature(), Some(Algorithm::MlDsa65));
        let s = strict_operational();
        assert_eq!(s.default_kem(), Some(Algorithm::MlKem1024));
        assert_eq!(s.default_signature(), Some(Algorithm::MlDsa87));
        // A document built by hand declares none until the author attaches them.
        let bare = Policy::new(d.document().clone()).unwrap();
        assert_eq!(bare.default_kem(), None);
        assert_eq!(bare.default_signature(), None);
    }

    #[test]
    fn defaults_must_be_of_the_right_family_and_authorized() {
        let bare = || Policy::new(default_operational().document().clone()).unwrap();
        let kem = |a| PolicyDefaults {
            kem: Some(a),
            signature: None,
        };
        let sig = |a| PolicyDefaults {
            kem: None,
            signature: Some(a),
        };
        for (defaults, bad) in [
            (kem(Algorithm::Aes256Gcm), Algorithm::Aes256Gcm),
            (kem(Algorithm::MlDsa65), Algorithm::MlDsa65),
            (sig(Algorithm::MlKem768), Algorithm::MlKem768),
            (kem(Algorithm::X25519MlKem768), Algorithm::X25519MlKem768),
            // Category 1, below the default profile's minimum of 3.
            (kem(Algorithm::MlKem512), Algorithm::MlKem512),
            (sig(Algorithm::MlDsa44), Algorithm::MlDsa44),
            // Disabled and legacy.
            (sig(Algorithm::SlhDsaSha2_128s), Algorithm::SlhDsaSha2_128s),
            (sig(Algorithm::Ed25519), Algorithm::Ed25519),
        ] {
            assert_eq!(
                bare().with_defaults(defaults),
                Err(PolicyError::InvalidDefault(bad))
            );
        }
        // Allowed by a rule, but below the minimum category.
        for (defaults, bad) in [
            (kem(Algorithm::MlKem512), Algorithm::MlKem512),
            (sig(Algorithm::MlDsa44), Algorithm::MlDsa44),
        ] {
            assert_eq!(
                restricted_allowed_below_minimum().with_defaults(defaults),
                Err(PolicyError::InvalidDefault(bad))
            );
        }
        // Not in the strict profile's rules.
        let strict = Policy::new(strict_operational().document().clone()).unwrap();
        assert_eq!(
            strict.with_defaults(kem(Algorithm::MlKem768)),
            Err(PolicyError::InvalidDefault(Algorithm::MlKem768))
        );
        // One explicitly denied operation is enough to refuse the default.
        let mut doc = default_operational().document().clone();
        for r in &mut doc.rules {
            if r.algorithm == Algorithm::MlKem1024 {
                r.operations.retain(|&o| o != Operation::Decapsulate);
            }
        }
        doc.rules.push(Rule {
            effect: Effect::Deny,
            algorithm: Algorithm::MlKem1024,
            operations: vec![Operation::Decapsulate],
        });
        assert_eq!(
            Policy::new(doc)
                .unwrap()
                .with_defaults(kem(Algorithm::MlKem1024)),
            Err(PolicyError::InvalidDefault(Algorithm::MlKem1024))
        );
        // Valid defaults are accepted and change nothing that `evaluate` decides.
        let ok = bare()
            .with_defaults(PolicyDefaults {
                kem: Some(Algorithm::MlKem1024),
                signature: Some(Algorithm::MlDsa87),
            })
            .unwrap();
        assert_eq!(ok.default_kem(), Some(Algorithm::MlKem1024));
        assert_eq!(ok.document(), bare().document());
    }

    #[test]
    fn strict_policy_validates() {
        let p = strict_operational();
        let doc = p.document().clone();
        assert_eq!(doc.id, "nokitty-strict");
        assert_eq!(doc.min_category, 5);
        assert!(Policy::new(doc.clone()).is_ok());
        // Every strict algorithm is also in the default profile, and nothing else is allowed.
        for r in &doc.rules {
            assert!(STRICT_ALGORITHMS.contains(&r.algorithm));
            assert!(registry::entry(r.algorithm).is_some_and(|e| e.in_default_policy));
        }
        // A strict policy cannot be installed over the default lineage (or vice versa).
        let mut store = PolicyStore::new(default_operational());
        assert!(store.install(p).is_err());
    }

    #[test]
    fn default_policy_validates() {
        let doc = default_operational().document().clone();
        assert_eq!(doc.id, "nokitty-default");
        assert_eq!(doc.mode, Mode::Operational);
        assert!(Policy::new(doc).is_ok());
    }

    // ------------------------------------------------------------------ mutation-testing kills
    // Gate G2 (registry classification) in both `evaluate` and `rules_permit`, on documents built
    // without validation so that a rule for each classification exists and only G2 can deny.

    fn unchecked(mode: Mode, class: ProviderClass, rules: Vec<(Algorithm, Operation)>) -> Policy {
        let mut doc = default_operational().document().clone();
        doc.mode = mode;
        doc.min_category = 1;
        doc.providers[0].class = class;
        doc.rules = rules
            .into_iter()
            .map(|(algorithm, op)| Rule {
                effect: Effect::Allow,
                algorithm,
                operations: vec![op],
            })
            .collect();
        Policy {
            doc,
            defaults: PolicyDefaults::default(),
        }
    }

    fn eval(p: &Policy, class: ProviderClass, a: Algorithm, op: Operation) -> Decision {
        let mut desc = full_capability_openssl();
        desc.class = class;
        let key = needs_key(op).then_some(KeyContext {
            algorithm: a,
            state: KeyState::Active,
            origin: KeyOrigin::Generated,
        });
        p.evaluate(&Request {
            algorithm: a,
            operation: op,
            provider: &desc,
            key,
            now: None,
        })
    }

    #[test]
    fn classification_gate_denies_disabled_research_and_legacy_producing_even_with_a_rule() {
        let op = ProviderClass::Operational;
        let p = unchecked(
            Mode::Operational,
            op,
            vec![
                (Algorithm::SlhDsaSha2_128s, Operation::Verify),
                (Algorithm::X25519MlKem768, Operation::Encapsulate),
                (Algorithm::Ed25519, Operation::Sign),
                (Algorithm::Ed25519, Operation::Verify),
            ],
        );
        assert_eq!(
            eval(&p, op, Algorithm::SlhDsaSha2_128s, Operation::Verify),
            Decision::Deny(DenyReason::AlgorithmNotExecutable(Classification::Disabled))
        );
        assert!(!p.rules_permit(Algorithm::SlhDsaSha2_128s, Operation::Verify));
        assert_eq!(
            eval(&p, op, Algorithm::X25519MlKem768, Operation::Encapsulate),
            Decision::Deny(DenyReason::ResearchOnlyAlgorithm)
        );
        assert!(!p.rules_permit(Algorithm::X25519MlKem768, Operation::Encapsulate));
        assert_eq!(
            eval(&p, op, Algorithm::Ed25519, Operation::Sign),
            Decision::Deny(DenyReason::LegacyAlgorithmProducing)
        );
        assert!(!p.rules_permit(Algorithm::Ed25519, Operation::Sign));
        // Consuming with a legacy algorithm passes G2.
        assert!(p.rules_permit(Algorithm::Ed25519, Operation::Verify));
        assert!(matches!(
            eval(&p, op, Algorithm::Ed25519, Operation::Verify),
            Decision::Allow(_)
        ));
    }

    #[test]
    fn research_mode_admits_research_only_algorithms() {
        let r = ProviderClass::Research;
        let p = unchecked(
            Mode::Research,
            r,
            vec![(Algorithm::X25519MlKem768, Operation::Encapsulate)],
        );
        assert!(p.rules_permit(Algorithm::X25519MlKem768, Operation::Encapsulate));
        assert!(matches!(
            eval(&p, r, Algorithm::X25519MlKem768, Operation::Encapsulate),
            Decision::Allow(_)
        ));
    }

    #[test]
    fn grants_carry_the_issuing_policy_identity() {
        let p = default_operational();
        let Decision::Allow(g) = eval(
            &p,
            ProviderClass::Operational,
            Algorithm::Sha256,
            Operation::Digest,
        ) else {
            panic!("SHA-256 digest is allowed by the default policy");
        };
        assert_eq!(g.policy_id(), "nokitty-default");
        assert_eq!(g.policy_version(), p.document().version);
        let mut doc = p.document().clone();
        doc.version = 7;
        let p7 = Policy::new(doc).unwrap();
        let Decision::Allow(g7) = eval(
            &p7,
            ProviderClass::Operational,
            Algorithm::Sha256,
            Operation::Digest,
        ) else {
            panic!("allowed");
        };
        assert_eq!(g7.policy_version(), 7);
    }
}

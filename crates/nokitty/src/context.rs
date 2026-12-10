//! `Context`: one validated policy, one provider per policy order, fixed at construction.

use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::policy::{
    Decision, Grant, KeyContext, Policy, ProviderClass, ProviderDescriptor, Request,
};
use nokitty_core::provider::{CONTRACT_VERSION, Provider};
use std::sync::Arc;

/// A bound context. Providers are bound in policy order, once (`PROVIDER_CONTRACT.md` §8).
pub struct Context {
    policy: Policy,
    providers: Vec<Arc<dyn Provider>>,
}

/// Builder for [`Context`].
#[derive(Default)]
pub struct ContextBuilder {
    policy: Option<Policy>,
    providers: Vec<Arc<dyn Provider>>,
}

/// Identity and self-tested capabilities of one loaded provider (`nokitty providers`).
#[derive(Clone, Debug)]
pub struct ProviderReport {
    /// Provider id.
    pub id: &'static str,
    /// Implementation name.
    pub implementation: &'static str,
    /// Implementation (runtime library) version.
    pub version: (u32, u32, u32),
    /// Provider class.
    pub class: ProviderClass,
    /// Build information string.
    pub build_info: String,
    /// Capabilities that passed the provider's self-tests. Capability is not authorization.
    pub capabilities: Vec<(Algorithm, Operation)>,
    /// Whether the active policy lists this provider.
    pub bound_by_policy: bool,
}

impl ContextBuilder {
    /// Set the policy (a built-in profile or a typed [`Policy`]).
    #[must_use]
    pub fn policy(mut self, p: impl Into<Policy>) -> Self {
        self.policy = Some(p.into());
        self
    }

    /// Load a provider. Providers outside the policy's provider list are never bound.
    #[must_use]
    pub fn provider(mut self, p: Arc<dyn Provider>) -> Self {
        self.providers.push(p);
        self
    }

    /// Validate and build.
    ///
    /// # Errors
    /// `InvalidPolicy` when no policy was set; `ProviderInitialization` when a provider speaks another
    /// contract major version; `ProviderUnavailable` when the policy lists no loaded provider.
    ///
    /// # Examples
    ///
    /// ```
    /// use nokitty::{Context, ErrorKind};
    /// let err = Context::builder().build().unwrap_err();
    /// assert_eq!(err.kind(), ErrorKind::InvalidPolicy);
    /// ```
    pub fn build(self) -> Result<Context, Error> {
        let policy = self
            .policy
            .ok_or_else(|| Error::new(ErrorKind::InvalidPolicy, "no policy was set"))?;
        for (i, p) in self.providers.iter().enumerate() {
            if self.providers[..i]
                .iter()
                .any(|q| q.identity().id == p.identity().id)
            {
                return Err(Error::new(
                    ErrorKind::ProviderInitialization,
                    "two providers with the same identifier",
                ));
            }
            if p.identity().contract_version.major != CONTRACT_VERSION.major {
                return Err(Error::new(
                    ErrorKind::ProviderInitialization,
                    "contract major version mismatch",
                ));
            }
        }
        let ctx = Context {
            policy,
            providers: self.providers,
        };
        ctx.bound_provider()?;
        Ok(ctx)
    }
}

impl From<crate::policy::Builtin> for Policy {
    fn from(b: crate::policy::Builtin) -> Policy {
        b.policy()
    }
}

fn descriptor(p: &dyn Provider) -> ProviderDescriptor {
    let id = p.identity();
    ProviderDescriptor {
        id: id.id,
        version: id.implementation_version,
        class: id.class,
        capabilities: p.capabilities().to_vec(),
    }
}

impl Context {
    /// Start building a context.
    #[must_use]
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nokitty::{Context, openssl_provider, policy::Builtin};
    /// # fn main() -> Result<(), nokitty::Error> {
    /// let ctx = Context::builder()
    ///     .policy(Builtin::Strict)
    ///     .provider(openssl_provider()?)
    ///     .build()?;
    /// for (alg, op) in ctx.capabilities() {
    ///     println!("{} {:?}", alg.canonical_id(), op);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> ContextBuilder {
        ContextBuilder::default()
    }

    /// The active policy (read-only inspection).
    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Reports for every loaded provider, whether or not the policy binds it.
    #[must_use]
    pub fn providers(&self) -> Vec<ProviderReport> {
        self.providers
            .iter()
            .map(|p| self.report(p.as_ref()))
            .collect()
    }

    /// The provider that would execute operations on `alg`: the bound provider (first in policy order that
    /// is loaded), reported only if it passed a self-test for at least one operation on `alg`. There is no
    /// per-algorithm routing and no fallback, so the answer never names a second provider.
    ///
    /// This is inspection, not authorization: the policy may still deny every operation on `alg`.
    #[must_use]
    pub fn provider_identity(&self, alg: Algorithm) -> Option<ProviderReport> {
        let p = self.bound_provider().ok()?;
        p.capabilities()
            .iter()
            .any(|&(a, _)| a == alg)
            .then(|| self.report(p.as_ref()))
    }

    fn report(&self, p: &dyn Provider) -> ProviderReport {
        let i = p.identity();
        let v = i.implementation_version;
        ProviderReport {
            id: i.id.0,
            implementation: i.implementation,
            version: (v.0, v.1, v.2),
            class: i.class,
            build_info: i.build_info.clone(),
            capabilities: p.capabilities().to_vec(),
            bound_by_policy: self
                .policy
                .document()
                .providers
                .iter()
                .any(|r| r.id == i.id),
        }
    }

    /// Self-tested capabilities of the bound provider.
    #[must_use]
    pub fn capabilities(&self) -> Vec<(Algorithm, Operation)> {
        self.bound_provider()
            .map(|p| p.capabilities().to_vec())
            .unwrap_or_default()
    }

    /// Deterministic binding: the first provider, in POLICY order, that is loaded. Capability is not consulted
    /// here, so an authorized provider that lacks a capability yields an error and never shifts work to a
    /// second provider.
    pub(crate) fn bound_provider(&self) -> Result<&Arc<dyn Provider>, Error> {
        for req in &self.policy.document().providers {
            if let Some(p) = self.providers.iter().find(|p| p.identity().id == req.id) {
                return Ok(p);
            }
        }
        Err(Error::new(
            ErrorKind::ProviderUnavailable,
            "no authorized provider is loaded",
        ))
    }

    /// Evaluate the policy for one operation against the bound provider.
    pub(crate) fn authorize(
        &self,
        alg: Algorithm,
        op: Operation,
        key: Option<KeyContext>,
    ) -> Result<(&Arc<dyn Provider>, Grant), Error> {
        let p = self.bound_provider()?;
        let d = descriptor(p.as_ref());
        match self.policy.evaluate(&Request {
            algorithm: alg,
            operation: op,
            provider: &d,
            key,
            now: self.now(),
        }) {
            Decision::Allow(g) => Ok((p, g)),
            Decision::Deny(r) => Err(Error::new(
                ErrorKind::from(r),
                "policy evaluation denied the request",
            )),
        }
    }
}

impl Context {
    /// Wall-clock time in Unix seconds, supplied to the policy only when the policy has a `not_after` bound
    /// (`POLICY_ENGINE.md` G0). A clock before the epoch yields `None`, which the policy refuses with
    /// `TimeRequired`: an unreadable clock fails closed.
    fn now(&self) -> Option<u64> {
        self.policy.document().not_after?;
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs())
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("policy", &self.policy.document().id)
            .field(
                "providers",
                &self
                    .providers
                    .iter()
                    .map(|p| p.identity().id.0)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl std::fmt::Debug for ContextBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextBuilder")
            .field("providers", &self.providers.len())
            .finish_non_exhaustive()
    }
}

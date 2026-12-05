//! Key lifecycle state machine. Normative source: `specifications/KEY_LIFECYCLE.md`.
//!
//! Mapping to NIST SP 800-57 Part 1 Rev. 5 §7 states:
//! Generated = pre-activation; Active = active; Retiring = active with a
//! designated successor (NoKitty-specific sub-state); Retired = deactivated;
//! Revoked = deactivated by authority, not known compromised (`NoKitty`);
//! Compromised = compromised; Destroyed = destroyed.

use crate::ids::Operation;

/// Lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyState {
    /// Created, not yet activated.
    Generated,
    /// In normal use.
    Active,
    /// In use; successor designated; retirement scheduled.
    Retiring,
    /// No new protection; may process existing data.
    Retired,
    /// Withdrawn by an authority without known compromise.
    Revoked,
    /// Known or suspected compromise.
    Compromised,
    /// Key material destroyed; metadata only.
    Destroyed,
}

impl KeyState {
    /// All states.
    pub const ALL: [KeyState; 7] = [
        KeyState::Generated,
        KeyState::Active,
        KeyState::Retiring,
        KeyState::Retired,
        KeyState::Revoked,
        KeyState::Compromised,
        KeyState::Destroyed,
    ];

    /// Whether `op` is permitted on a key in this state (`KEY_LIFECYCLE.md` §3).
    #[must_use]
    pub const fn permits(self, op: Operation) -> bool {
        use KeyState::{Active, Compromised, Destroyed, Generated, Retired, Retiring, Revoked};
        use Operation::{
            Decapsulate, ExportPrivateKey, ExportPublicKey, ImportPublicKey, Open, Verify,
        };
        match self {
            Generated => matches!(op, ExportPublicKey | ExportPrivateKey),
            Active | Retiring => true,
            Retired => matches!(
                op,
                Decapsulate | Verify | Open | ExportPublicKey | ImportPublicKey
            ),
            // Signature validity after revocation cannot be time-bounded without
            // trusted timestamps (not in v0.1): Verify is denied. Owners may
            // still recover their own data.
            Revoked => matches!(op, Decapsulate | Open),
            // Forgeries are possible: Verify denied. The adversary already
            // holds the key, so denying the owner Decapsulate/Open only harms
            // availability; producing operations are never permitted.
            Compromised => matches!(op, Decapsulate | Open),
            Destroyed => false,
        }
    }
}

/// Who requests a transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    /// The key's owner / custodian.
    Owner,
    /// The trust authority that authorized the key.
    TrustAuthority,
    /// An independent recovery authority (`RECOVERY_ENGINE.md`).
    RecoveryAuthority,
    /// Anything else (including untrusted input).
    Untrusted,
}

/// Transition failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// The (from, to) pair is not an edge of the state machine.
    ProhibitedTransition {
        /// Source state.
        from: KeyState,
        /// Target state.
        to: KeyState,
    },
    /// Edge exists but the actor may not take it.
    UnauthorizedActor {
        /// Source state.
        from: KeyState,
        /// Target state.
        to: KeyState,
        /// Rejected actor.
        actor: Actor,
    },
}

/// Is `(from, to)` an edge? Monotone: no edge ever returns to Generated,
/// Active or Retiring from Retired/Revoked/Compromised/Destroyed (NK-INV-014).
#[must_use]
pub const fn is_edge(from: KeyState, to: KeyState) -> bool {
    use KeyState::{Active, Compromised, Destroyed, Generated, Retired, Retiring, Revoked};
    matches!(
        (from, to),
        (Generated, Active | Compromised | Destroyed)
            | (Active, Retiring | Retired | Revoked | Compromised)
            | (Retiring, Retired | Revoked | Compromised)
            | (Retired, Revoked | Compromised | Destroyed)
            | (Revoked, Compromised | Destroyed)
            | (Compromised, Destroyed)
    )
}

/// Restrictive (safety-direction) transitions may be requested by more actors
/// than permissive ones. Activation is the only permissive edge.
///
/// # Errors
///
/// A `LifecycleError` for an edge that does not exist or an actor not permitted on it.
pub fn transition(from: KeyState, to: KeyState, actor: Actor) -> Result<KeyState, LifecycleError> {
    use KeyState::{Active, Compromised, Destroyed, Generated, Retired, Retiring, Revoked};
    if !is_edge(from, to) {
        return Err(LifecycleError::ProhibitedTransition { from, to });
    }
    let allowed = match (to, actor) {
        (_, Actor::Untrusted) | (Generated, _) => false,
        (Active | Retiring | Retired | Destroyed, a) => a == Actor::Owner,
        (Revoked, a) => matches!(a, Actor::Owner | Actor::TrustAuthority),
        (Compromised, _) => true,
    };
    if allowed {
        Ok(to)
    } else {
        Err(LifecycleError::UnauthorizedActor { from, to, actor })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use KeyState::*;

    #[test]
    fn no_path_back_to_usable_states() {
        for from in [Retired, Revoked, Compromised, Destroyed] {
            for to in [Generated, Active, Retiring] {
                assert!(!is_edge(from, to), "{from:?}->{to:?}");
            }
        }
    }

    #[test]
    fn destroyed_is_terminal_and_inert() {
        for to in KeyState::ALL {
            assert!(!is_edge(Destroyed, to));
        }
        for op in Operation::ALL {
            assert!(!Destroyed.permits(op));
        }
    }

    #[test]
    fn producing_ops_never_allowed_outside_active_retiring() {
        use crate::ids::Direction;
        for s in [Generated, Retired, Revoked, Compromised, Destroyed] {
            for op in Operation::ALL {
                if op.direction() == Direction::Producing {
                    assert!(!s.permits(op), "{s:?} permits {op:?}");
                }
            }
        }
    }

    #[test]
    fn untrusted_actor_can_take_no_edge() {
        for from in KeyState::ALL {
            for to in KeyState::ALL {
                if is_edge(from, to) {
                    assert!(transition(from, to, Actor::Untrusted).is_err());
                }
            }
        }
    }

    #[test]
    fn only_owner_activates() {
        assert_eq!(transition(Generated, Active, Actor::Owner), Ok(Active));
        assert!(transition(Generated, Active, Actor::TrustAuthority).is_err());
        assert!(transition(Generated, Active, Actor::RecoveryAuthority).is_err());
    }

    #[test]
    fn compromise_can_be_declared_by_any_trusted_actor() {
        for a in [
            Actor::Owner,
            Actor::TrustAuthority,
            Actor::RecoveryAuthority,
        ] {
            assert_eq!(transition(Active, Compromised, a), Ok(Compromised));
        }
    }

    #[test]
    fn exhaustive_reachability_from_compromised() {
        // From Compromised, the only reachable states are Compromised and Destroyed.
        let mut reach = vec![Compromised];
        let mut i = 0;
        while i < reach.len() {
            for to in KeyState::ALL {
                if is_edge(reach[i], to) && !reach.contains(&to) {
                    reach.push(to);
                }
            }
            i += 1;
        }
        reach.sort();
        assert_eq!(reach, vec![Compromised, Destroyed]);
    }
}

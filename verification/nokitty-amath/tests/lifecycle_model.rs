//! NK-AMATH-002 / 011 / 013: the key lifecycle as a finite transition system, checked exhaustively
//! against the production functions (`is_edge`, `transition`, `permits`, `Policy::evaluate`) and
//! against the normative tables in the specifications.
//!
//! The domain is finite (7 states, 4 actors, 14 operations, 35 algorithms), so every statement below is
//! checked on every element of it: these are complete checks, not samples. The sampled property tests
//! in `verification/nokitty-properties` and the five-state sample in `invariants.rs` remain; this file
//! supersedes neither, it closes the domain.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed assertion is the test result"
)]

use nokitty_core::ids::{Algorithm, Direction, Family, Operation};
use nokitty_core::key_lifecycle::{Actor, KeyState, is_edge, transition};
use nokitty_core::policy::{
    Decision, Effect, KeyContext, KeyOrigin, LIBOQS, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy,
    PolicyDocument, ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule, Version,
    VersionRange, default_operational, strict_operational,
};
use nokitty_core::registry::{self, Classification};
use std::collections::BTreeSet;

const ACTORS: [Actor; 4] = [
    Actor::Owner,
    Actor::TrustAuthority,
    Actor::RecoveryAuthority,
    Actor::Untrusted,
];
const ABBREVIATIONS: [&str; 7] = ["Gen", "Act", "Ring", "Red", "Rev", "Comp", "Dest"];

fn edges() -> BTreeSet<(KeyState, KeyState)> {
    let mut out = BTreeSet::new();
    for a in KeyState::ALL {
        for b in KeyState::ALL {
            if is_edge(a, b) {
                out.insert((a, b));
            }
        }
    }
    out
}

fn state_named(name: &str) -> KeyState {
    KeyState::ALL
        .into_iter()
        .zip(ABBREVIATIONS)
        .find(|(s, abbr)| format!("{s:?}") == name || *abbr == name)
        .map_or_else(|| panic!("unknown state name {name:?}"), |(s, _)| s)
}

fn actor_named(name: &str) -> Actor {
    ACTORS
        .into_iter()
        .find(|a| format!("{a:?}") == name)
        .unwrap_or_else(|| panic!("unknown actor name {name:?}"))
}

fn operation_named(name: &str) -> Operation {
    Operation::ALL
        .into_iter()
        .find(|o| format!("{o:?}") == name)
        .unwrap_or_else(|| panic!("unknown operation name {name:?}"))
}

/// Body rows of the first Markdown table after `marker` (header and separator skipped).
fn table_after<'a>(doc: &'a str, marker: &str) -> Vec<Vec<&'a str>> {
    let start = doc
        .find(marker)
        .unwrap_or_else(|| panic!("marker {marker:?} not found"));
    doc[start..]
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            l.trim()
                .trim_matches('|')
                .split('|')
                .map(str::trim)
                .collect()
        })
        .collect()
}

fn list(cell: &str) -> impl Iterator<Item = &str> {
    cell.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn edges_from_table(rows: &[Vec<&str>]) -> BTreeSet<(KeyState, KeyState)> {
    rows.iter()
        .flat_map(|r| list(r[1]).map(move |to| (state_named(r[0]), state_named(to))))
        .collect()
}

const STATE_MODELS: &str = include_str!("../../../specifications/STATE_MODELS.md");
const MATH_MODEL: &str = include_str!("../../../specifications/MATHEMATICAL_SECURITY_MODEL.md");
const KEY_LIFECYCLE: &str = include_str!("../../../specifications/KEY_LIFECYCLE.md");

/// Lemma 9 of `MATHEMATICAL_SECURITY_MODEL.md` §6, machine-checked with the height function *as
/// documented* (parsed from the table), over the edge relation *as implemented*.
#[test]
fn lemma_9_holds_for_the_documented_height_function() {
    let heights = table_after(MATH_MODEL, "Define a height function h by:");
    let h = |s: KeyState| -> u32 {
        heights
            .iter()
            .find(|r| state_named(r[0]) == s)
            .map(|r| r[1].parse().unwrap())
            .unwrap()
    };
    assert_eq!(heights.len(), 7);
    for (a, b) in edges() {
        assert!(h(b) > h(a), "edge {a:?} -> {b:?} does not increase h");
    }
    // Consequence (2) / NK-INV-014: nothing with h >= 3 reaches Active or Retiring.
    for s in KeyState::ALL.into_iter().filter(|&s| h(s) >= 3) {
        let r = reachable(s, &|a, b| is_edge(a, b));
        assert!(!r.contains(&KeyState::Active) && !r.contains(&KeyState::Retiring));
    }
}

#[test]
fn specification_tables_match_the_code() {
    let code = edges();
    let math = edges_from_table(&table_after(
        MATH_MODEL,
        "## 6. Key lifecycle as a monotone",
    ));
    let models = edges_from_table(&table_after(STATE_MODELS, "Edges (`is_edge`):"));
    assert_eq!(math, code, "MATHEMATICAL_SECURITY_MODEL.md §6 edge table");
    assert_eq!(models, code, "STATE_MODELS.md §5 edge table");

    // Actor table (STATE_MODELS.md §5): for every edge, exactly the listed actors may take it.
    let actors = table_after(
        STATE_MODELS,
        "Who may take an edge depends on the target state",
    );
    let mut covered = BTreeSet::new();
    for row in &actors {
        let allowed: BTreeSet<String> = list(row[1])
            .map(|a| format!("{:?}", actor_named(a)))
            .collect();
        for to in list(row[0]).map(state_named) {
            covered.insert(to);
            for &(from, _) in code.iter().filter(|&&(_, t)| t == to) {
                for actor in ACTORS {
                    let ok = transition(from, to, actor).is_ok();
                    assert_eq!(
                        ok,
                        allowed.contains(&format!("{actor:?}")),
                        "{from:?} -> {to:?} by {actor:?}"
                    );
                }
            }
        }
    }
    // Every edge target has a row; Generated is never a target.
    let targets: BTreeSet<KeyState> = code.iter().map(|&(_, t)| t).collect();
    assert_eq!(covered, targets);
    assert!(!targets.contains(&KeyState::Generated));
    // Non-edges are refused for every actor.
    for a in KeyState::ALL {
        for b in KeyState::ALL {
            if !is_edge(a, b) {
                assert!(ACTORS.iter().all(|&x| transition(a, b, x).is_err()));
            }
        }
    }

    // Permission table (KEY_LIFECYCLE.md §3) against KeyState::permits, for all 7 x 14 pairs.
    let perms = table_after(KEY_LIFECYCLE, "## 3. States");
    assert_eq!(perms.len(), 7);
    for row in &perms {
        let state = state_named(row[0]);
        let documented: BTreeSet<Operation> = match row[2] {
            "All applicable" => Operation::ALL.into_iter().collect(),
            "Nothing" => BTreeSet::new(),
            "Export (public and private) only" => {
                [Operation::ExportPublicKey, Operation::ExportPrivateKey]
                    .into_iter()
                    .collect()
            }
            other => list(other.split('(').next().unwrap())
                .map(operation_named)
                .collect(),
        };
        let code: BTreeSet<Operation> = Operation::ALL
            .into_iter()
            .filter(|&o| state.permits(o))
            .collect();
        assert_eq!(documented, code, "KEY_LIFECYCLE.md §3 row {state:?}");
    }
}

fn reachable(from: KeyState, step: &dyn Fn(KeyState, KeyState) -> bool) -> BTreeSet<KeyState> {
    let mut seen = BTreeSet::from([from]);
    let mut stack = vec![from];
    while let Some(s) = stack.pop() {
        for t in KeyState::ALL {
            if step(s, t) && seen.insert(t) {
                stack.push(t);
            }
        }
    }
    seen
}

fn maximal_paths(from: KeyState) -> Vec<Vec<KeyState>> {
    let next: Vec<KeyState> = KeyState::ALL
        .into_iter()
        .filter(|&t| is_edge(from, t))
        .collect();
    if next.is_empty() {
        return vec![vec![from]];
    }
    next.into_iter()
        .flat_map(maximal_paths)
        .map(|mut p| {
            p.insert(0, from);
            p
        })
        .collect()
}

/// Every complete lifecycle ends in Destroyed; the longest has six transitions. The facade creates
/// keys directly in Active (`StateCell::activated`), so both starting points are enumerated.
#[test]
fn every_maximal_lifecycle_ends_in_destroyed() {
    for (start, count, longest) in [(KeyState::Generated, 16, 6), (KeyState::Active, 14, 5)] {
        let paths = maximal_paths(start);
        assert_eq!(paths.len(), count, "maximal paths from {start:?}");
        assert!(paths.iter().all(|p| p.last() == Some(&KeyState::Destroyed)));
        assert_eq!(paths.iter().map(|p| p.len() - 1).max(), Some(longest));
    }
}

/// Temporal properties of the actor-labelled transition system (CTL over a 7-state Kripke structure,
/// decided by exhaustive reachability).
#[test]
fn temporal_properties_of_the_actor_labelled_system() {
    use KeyState::{Active, Compromised, Revoked};
    let by = |actor: Actor| move |a: KeyState, b: KeyState| transition(a, b, actor).is_ok();
    let any_trusted =
        |a: KeyState, b: KeyState| ACTORS[..3].iter().any(|&x| transition(a, b, x).is_ok());
    for s in KeyState::ALL {
        // AG EF Destroyed for the owner alone: the owner can always end a key's life.
        assert!(
            reachable(s, &by(Actor::Owner)).contains(&KeyState::Destroyed),
            "{s:?}"
        );
        // An untrusted actor moves nothing.
        assert_eq!(reachable(s, &by(Actor::Untrusted)), BTreeSet::from([s]));
        // AG(deactivated -> AG no producing operation), for every trusted actor.
        if matches!(
            s,
            KeyState::Retired | KeyState::Revoked | KeyState::Compromised | KeyState::Destroyed
        ) {
            for t in reachable(s, &any_trusted) {
                assert!(
                    Operation::ALL
                        .iter()
                        .all(|&o| o.direction() != Direction::Producing || !t.permits(o)),
                    "{t:?} reachable from {s:?} permits a producing operation"
                );
            }
        }
    }
    // Authorities can only restrict an active key, never retire, destroy or re-activate it.
    assert_eq!(
        reachable(Active, &by(Actor::TrustAuthority)),
        BTreeSet::from([Active, Revoked, Compromised])
    );
    assert_eq!(
        reachable(Active, &by(Actor::RecoveryAuthority)),
        BTreeSet::from([Active, Compromised])
    );
    // AG(Compromised -> AG in {Compromised, Destroyed}).
    assert_eq!(
        reachable(Compromised, &any_trusted),
        BTreeSet::from([Compromised, KeyState::Destroyed])
    );
}

/// Observation O-1 (`ADVANCED_MATH_ASSURANCE.md` §7): exactly two edges enlarge the set of permitted operations.
/// Generated -> Active is the documented activation. Generated -> Compromised, which any trusted actor
/// may take, adds the consuming operations Decapsulate and Open while removing export. The code
/// comment and `STATE_MODELS.md` call activation "the only permissive edge"; that is true of the
/// producing operations, not of the permission set.
#[test]
fn permission_enlarging_edges_are_exactly_activation_and_early_compromise() {
    let permitted = |s: KeyState| -> BTreeSet<Operation> {
        Operation::ALL
            .into_iter()
            .filter(|&o| s.permits(o))
            .collect()
    };
    let enlarging: BTreeSet<(KeyState, KeyState)> = edges()
        .into_iter()
        .filter(|&(a, b)| !permitted(b).is_subset(&permitted(a)))
        .collect();
    assert_eq!(
        enlarging,
        BTreeSet::from([
            (KeyState::Generated, KeyState::Active),
            (KeyState::Generated, KeyState::Compromised)
        ])
    );
    let added: BTreeSet<Operation> = permitted(KeyState::Compromised)
        .difference(&permitted(KeyState::Generated))
        .copied()
        .collect();
    assert_eq!(
        added,
        BTreeSet::from([Operation::Decapsulate, Operation::Open])
    );
    assert!(added.iter().all(|o| o.direction() == Direction::Consuming));
    // Only the owner can take the activation edge; any trusted actor can take the other.
    assert!(
        transition(
            KeyState::Generated,
            KeyState::Compromised,
            Actor::RecoveryAuthority
        )
        .is_ok()
    );
    // No edge enlarges the set of permitted *producing* operations except activation.
    let producing = |s: KeyState| -> BTreeSet<Operation> {
        permitted(s)
            .into_iter()
            .filter(|o| o.direction() == Direction::Producing)
            .collect()
    };
    let enlarging_producing: Vec<_> = edges()
        .into_iter()
        .filter(|&(a, b)| !producing(b).is_subset(&producing(a)))
        .collect();
    assert_eq!(
        enlarging_producing,
        vec![(KeyState::Generated, KeyState::Active)]
    );
}

// ------------------------------------------------------------------------- policy composition (G0-G7)

fn needs_key(op: Operation) -> bool {
    !matches!(
        op,
        Operation::GenerateKey
            | Operation::ImportPublicKey
            | Operation::ImportPrivateKey
            | Operation::Digest
    )
}

static LIBOQS_ACCEPTED: [VersionRange; 1] = [VersionRange {
    min: Version(0, 14, 0),
    max_exclusive: Version(1, 0, 0),
}];

/// Every Allow rule `Policy::new` accepts, for every algorithm.
fn permissive(mode: Mode, allow_imported_seal: bool, not_after: Option<u64>) -> Policy {
    let rules = Algorithm::ALL
        .into_iter()
        .filter_map(|a| {
            let class = registry::classification(a);
            let ops: Vec<Operation> = Operation::ALL
                .into_iter()
                .filter(|o| o.applies_to(a.family()))
                .filter(|o| match class {
                    Classification::Disabled | Classification::Unknown => false,
                    Classification::ResearchOnly => mode == Mode::Research,
                    Classification::LegacyReadOnly | Classification::Deprecated => {
                        o.direction() == Direction::Consuming
                    }
                    Classification::Approved | Classification::ApprovedRestricted => true,
                })
                .collect();
            (!ops.is_empty()).then_some(Rule {
                effect: Effect::Allow,
                algorithm: a,
                operations: ops,
            })
        })
        .collect();
    let providers = match mode {
        Mode::Operational => vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        Mode::Research => vec![ProviderRequirement {
            id: LIBOQS,
            class: ProviderClass::Research,
            accepted: &LIBOQS_ACCEPTED,
        }],
    };
    Policy::new(PolicyDocument {
        id: "synthetic-permissive".into(),
        version: 1,
        mode,
        min_category: 1,
        providers,
        rules,
        allow_seal_with_imported_symmetric_key: allow_imported_seal,
        not_after,
    })
    .expect("synthetic policy validates")
}

/// The authorization condition, restated as one conjunction from `POLICY_ENGINE.md` §5 (gates G0-G7)
/// and `KEY_LIFECYCLE.md` §3, independent of the gate order.
fn expected_allow(p: &Policy, req: &Request<'_>) -> bool {
    let d = p.document();
    let (alg, op) = (req.algorithm, req.operation);
    let in_time = d.not_after.is_none_or(|na| req.now.is_some_and(|t| t < na));
    let executable = match registry::classification(alg) {
        Classification::Disabled | Classification::Unknown => false,
        Classification::ResearchOnly => d.mode == Mode::Research,
        Classification::LegacyReadOnly | Classification::Deprecated => {
            op.direction() == Direction::Consuming
        }
        Classification::Approved | Classification::ApprovedRestricted => true,
    };
    let provider_ok = d.providers.iter().any(|r| {
        r.id == req.provider.id
            && r.class == req.provider.class
            && r.accepted.iter().any(|v| v.contains(req.provider.version))
    });
    let category_ok = alg.security_category().is_none_or(|c| c >= d.min_category);
    let rule = |e: Effect| {
        d.rules
            .iter()
            .any(|r| r.effect == e && r.algorithm == alg && r.operations.contains(&op))
    };
    let key_ok = match req.key {
        None => !needs_key(op),
        Some(k) => {
            needs_key(op)
                && k.algorithm == alg
                && k.state.permits(op)
                && !(alg.family() == Family::Aead
                    && op == Operation::Seal
                    && k.origin == KeyOrigin::Imported
                    && !d.allow_seal_with_imported_symmetric_key)
        }
    };
    in_time
        && op.applies_to(alg.family())
        && executable
        && provider_ok
        && category_ok
        && !rule(Effect::Deny)
        && rule(Effect::Allow)
        && key_ok
        && req.provider.supports(alg, op)
}

fn all_capabilities() -> Vec<(Algorithm, Operation)> {
    Algorithm::ALL
        .into_iter()
        .flat_map(|a| Operation::ALL.into_iter().map(move |o| (a, o)))
        .filter(|(a, o)| o.applies_to(a.family()))
        .collect()
}

/// Providers: accepted with every capability, accepted without capabilities, a rejected version, and
/// the wrong class for operational use.
fn providers() -> [ProviderDescriptor; 4] {
    let full = all_capabilities();
    [
        ProviderDescriptor {
            id: OPENSSL,
            version: Version(3, 5, 10),
            class: ProviderClass::Operational,
            capabilities: full.clone(),
        },
        ProviderDescriptor {
            id: OPENSSL,
            version: Version(3, 5, 10),
            class: ProviderClass::Operational,
            capabilities: Vec::new(),
        },
        ProviderDescriptor {
            id: OPENSSL,
            version: Version(3, 6, 0),
            class: ProviderClass::Operational,
            capabilities: full.clone(),
        },
        ProviderDescriptor {
            id: LIBOQS,
            version: Version(0, 14, 0),
            class: ProviderClass::Research,
            capabilities: full,
        },
    ]
}

/// No key, then every state x origin x (matching, mismatching) key algorithm: 29 variants.
fn key_variants(alg: Algorithm) -> Vec<Option<KeyContext>> {
    let other = if alg == Algorithm::MlKem768 {
        Algorithm::MlKem1024
    } else {
        Algorithm::MlKem768
    };
    let mut keys = vec![None];
    for state in KeyState::ALL {
        for origin in [KeyOrigin::Generated, KeyOrigin::Imported] {
            for key_alg in [alg, other] {
                keys.push(Some(KeyContext {
                    algorithm: key_alg,
                    state,
                    origin,
                }));
            }
        }
    }
    keys
}

/// Exhaustive composition of the policy engine with the lifecycle: every algorithm, operation,
/// lifecycle state, key origin, key presence and key-algorithm match, provider (accepted, lacking the
/// capability, rejected version, wrong class), time, and six policies. `evaluate` must allow exactly
/// when the conjunction holds, and a grant must name what was asked.
#[test]
fn policy_and_lifecycle_compose_exhaustively() {
    let policies = [
        default_operational(),
        strict_operational(),
        permissive(Mode::Operational, false, None),
        permissive(Mode::Operational, true, None),
        permissive(Mode::Operational, false, Some(1000)),
        permissive(Mode::Research, true, None),
    ];
    let providers = providers();
    let mut evaluated = 0usize;
    let mut allowed = 0usize;
    let mut allowed_by_state = [0usize; 7];
    for p in &policies {
        for prov in &providers {
            for alg in Algorithm::ALL {
                let keys = key_variants(alg);
                for op in Operation::ALL {
                    for key in &keys {
                        for now in [None, Some(999), Some(1000)] {
                            let req = Request {
                                algorithm: alg,
                                operation: op,
                                provider: prov,
                                key: *key,
                                now,
                            };
                            let decision = p.evaluate(&req);
                            let expect = expected_allow(p, &req);
                            evaluated += 1;
                            match decision {
                                Decision::Allow(g) => {
                                    assert!(
                                        expect,
                                        "allowed but not expected: {req:?} under {}",
                                        p.document().id
                                    );
                                    assert!(g.covers(prov.id, alg, op));
                                    assert_eq!(
                                        (g.policy_id(), g.policy_version()),
                                        (p.document().id.as_str(), p.document().version)
                                    );
                                    allowed += 1;
                                    if let Some(k) = key {
                                        allowed_by_state[KeyState::ALL
                                            .iter()
                                            .position(|&s| s == k.state)
                                            .unwrap()] += 1;
                                        // The lifecycle facts the composition must preserve.
                                        assert!(k.state.permits(op));
                                        if op.direction() == Direction::Producing {
                                            assert!(matches!(
                                                k.state,
                                                KeyState::Active | KeyState::Retiring
                                            ));
                                        }
                                    }
                                }
                                Decision::Deny(reason) => {
                                    assert!(
                                        !expect,
                                        "denied ({reason:?}) but expected: {req:?} under {}",
                                        p.document().id
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // 6 policies x 4 providers x 35 algorithms x 14 operations x 29 key variants x 3 clock values.
    assert_eq!(evaluated, 6 * 4 * 35 * 14 * 29 * 3);
    assert!(allowed > 0);
    // Destroyed keys are never used; every other state is exercised by some allowed request.
    assert_eq!(allowed_by_state[6], 0);
    assert!(
        allowed_by_state[..6].iter().all(|&n| n > 0),
        "{allowed_by_state:?}"
    );
}

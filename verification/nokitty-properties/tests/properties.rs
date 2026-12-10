//! Property-based tests (`VERIFICATION_STRATEGY.md` Level 6, `OPUS_TO_HAIKU_CONTRACT.md` H-8).
//!
//! Each property is a universally quantified statement over generated inputs. Together they cover
//! three things:
//! - the strict codecs: every accepted input is the unique canonical encoding of its value;
//! - the policy engine: no grant without an Allow rule, and Deny always overrides Allow;
//! - the key lifecycle: once a key leaves service, no sequence of transitions brings it back.
//!
//! Case counts can be raised with `PROPTEST_CASES`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nokitty_core::ids::{Algorithm, Direction, Operation};
use nokitty_core::key_formats::{decode_pkcs8_seed, decode_spki, encode_pkcs8_seed, encode_spki};
use nokitty_core::key_lifecycle::{Actor, KeyState, transition};
use nokitty_core::oid;
use nokitty_core::pem::{self, LABEL_PRIVATE_KEY, LABEL_PUBLIC_KEY};
use nokitty_core::policy::{
    Decision, Effect, KeyContext, KeyOrigin, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy,
    PolicyDocument, ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule, Version,
};
use nokitty_core::registry::{self, Classification};
use nokitty_core::sizes;
use proptest::prelude::*;

// ------------------------------------------------------------------------------------ generators

fn any_algorithm() -> impl Strategy<Value = Algorithm> {
    (0..Algorithm::ALL.len()).prop_map(|i| Algorithm::ALL[i])
}

fn any_operation() -> impl Strategy<Value = Operation> {
    (0..Operation::ALL.len()).prop_map(|i| Operation::ALL[i])
}

fn any_state() -> impl Strategy<Value = KeyState> {
    (0..KeyState::ALL.len()).prop_map(|i| KeyState::ALL[i])
}

fn any_actor() -> impl Strategy<Value = Actor> {
    prop_oneof![
        Just(Actor::Owner),
        Just(Actor::TrustAuthority),
        Just(Actor::RecoveryAuthority),
        Just(Actor::Untrusted),
    ]
}

/// ML-DSA algorithms: any byte string of the right length is a structurally valid public key, so
/// SPKI round trips can be generated without a provider. (ML-KEM keys must also pass the FIPS 203
/// modulus check, which random bytes almost never do.)
fn mldsa_algorithm() -> impl Strategy<Value = Algorithm> {
    prop_oneof![
        Just(Algorithm::MlDsa44),
        Just(Algorithm::MlDsa65),
        Just(Algorithm::MlDsa87)
    ]
}

/// Algorithms with a seed-only PKCS#8 form.
fn seed_algorithm() -> impl Strategy<Value = Algorithm> {
    prop_oneof![
        Just(Algorithm::MlKem512),
        Just(Algorithm::MlKem768),
        Just(Algorithm::MlKem1024),
        Just(Algorithm::MlDsa44),
        Just(Algorithm::MlDsa65),
        Just(Algorithm::MlDsa87),
    ]
}

fn seed_len(alg: Algorithm) -> usize {
    if sizes::mlkem_sizes(alg).is_some() {
        64
    } else {
        32
    }
}

/// Mutate one byte or truncate, so that properties are exercised near valid encodings rather than
/// only on uniformly random bytes (which almost never parse).
#[derive(Clone, Debug)]
enum Mutation {
    Flip { index: usize, xor: u8 },
    Truncate { keep: usize },
    Append { byte: u8 },
}

fn any_mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), 1u8..=255).prop_map(|(index, xor)| Mutation::Flip { index, xor }),
        any::<usize>().prop_map(|keep| Mutation::Truncate { keep }),
        any::<u8>().prop_map(|byte| Mutation::Append { byte }),
    ]
}

fn apply(m: &Mutation, input: &[u8]) -> Vec<u8> {
    let mut v = input.to_vec();
    match *m {
        Mutation::Flip { index, xor } => {
            if !v.is_empty() {
                let i = index % v.len();
                v[i] ^= xor;
            }
        }
        Mutation::Truncate { keep } => v.truncate(keep % v.len().max(1)),
        Mutation::Append { byte } => v.push(byte),
    }
    v
}

// ------------------------------------------------------------------------------------------ OID

proptest! {
    /// Every OID the decoder accepts is re-encoded to exactly the bytes it came from.
    #[test]
    fn oid_decode_accepts_only_canonical_der(bytes in proptest::collection::vec(any::<u8>(), 0..48)) {
        if let Ok(arcs) = oid::decode(&bytes) {
            prop_assert_eq!(oid::encode(&arcs).unwrap(), bytes);
        }
    }

    /// Encoding then decoding returns the arcs, for every arc list the encoder accepts.
    #[test]
    fn oid_encode_decode_round_trip(
        first in 0u64..=2,
        second in prop_oneof![0u64..200, any::<u64>()],
        rest in proptest::collection::vec(prop_oneof![0u64..100_000, any::<u64>()], 0..12),
    ) {
        let mut arcs = vec![first, second];
        arcs.extend(rest);
        // Whatever the encoder accepts, the decoder must accept and invert.
        if let Ok(der) = oid::encode(&arcs) {
            prop_assert_eq!(oid::decode(&der).unwrap(), arcs);
        }
    }

    /// Mutations of a registered algorithm's OID either fail or name exactly the canonical bytes.
    #[test]
    fn oid_mutations_never_alias(alg in any_algorithm(), m in any_mutation()) {
        if let Some(arcs) = alg.oid() {
            let der = apply(&m, &oid::encode(arcs).unwrap());
            if let Ok(found) = oid::algorithm_from_der(&der) {
                prop_assert_eq!(oid::encode(found.oid().unwrap()).unwrap(), der);
            }
        }
    }
}

// ------------------------------------------------------------------------------------------ PEM

proptest! {
    #[test]
    fn pem_round_trip(der in proptest::collection::vec(any::<u8>(), 1..2048), private in any::<bool>()) {
        let label = if private { LABEL_PRIVATE_KEY } else { LABEL_PUBLIC_KEY };
        let text = pem::encode(label, &der).unwrap();
        let back = pem::decode(label, text.expose_secret()).unwrap();
        prop_assert_eq!(back.expose_secret(), &der);
    }

    /// The decoder accepts exactly one textual form per object: any mutation of a valid PEM either
    /// fails or is itself the canonical encoding of what it decodes to.
    #[test]
    fn pem_accepts_only_canonical_text(
        der in proptest::collection::vec(any::<u8>(), 1..512),
        m in any_mutation(),
    ) {
        let text = pem::encode(LABEL_PUBLIC_KEY, &der).unwrap();
        let mutated = apply(&m, text.expose_secret());
        if let Ok(decoded) = pem::decode(LABEL_PUBLIC_KEY, &mutated) {
            let again = pem::encode(LABEL_PUBLIC_KEY, decoded.expose_secret()).unwrap();
            prop_assert_eq!(again.expose_secret(), &mutated);
        }
    }

    /// A public-key PEM is never accepted under the private-key label, or the reverse.
    #[test]
    fn pem_label_is_binding(der in proptest::collection::vec(any::<u8>(), 1..256)) {
        let public = pem::encode(LABEL_PUBLIC_KEY, &der).unwrap();
        prop_assert!(pem::decode(LABEL_PRIVATE_KEY, public.expose_secret()).is_err());
        let private = pem::encode(LABEL_PRIVATE_KEY, &der).unwrap();
        prop_assert!(pem::decode(LABEL_PUBLIC_KEY, private.expose_secret()).is_err());
    }
}

// ----------------------------------------------------------------------------------- SPKI, PKCS#8

proptest! {
    #[test]
    fn spki_round_trip_mldsa(alg in mldsa_algorithm(), bytes in proptest::collection::vec(any::<u8>(), 2592)) {
        let (pk_len, _, _) = sizes::mldsa_sizes(alg).unwrap();
        let key = bytes[..pk_len].to_vec();
        let der = encode_spki(alg, &key).unwrap();
        let back = decode_spki(&der).unwrap();
        prop_assert_eq!(back.algorithm, alg);
        prop_assert_eq!(back.key, key);
    }

    /// Every SPKI the decoder accepts is the unique encoding of its (algorithm, key) pair.
    #[test]
    fn spki_accepts_only_canonical_der(alg in mldsa_algorithm(), m in any_mutation()) {
        let (pk_len, _, _) = sizes::mldsa_sizes(alg).unwrap();
        let der = apply(&m, &encode_spki(alg, &vec![0x5a; pk_len]).unwrap());
        if let Ok(k) = decode_spki(&der) {
            prop_assert_eq!(encode_spki(k.algorithm, &k.key).unwrap(), der);
        }
    }

    #[test]
    fn pkcs8_seed_round_trip(alg in seed_algorithm(), fill in any::<u8>()) {
        let seed = vec![fill; seed_len(alg)];
        let der = encode_pkcs8_seed(alg, &seed).unwrap();
        let back = decode_pkcs8_seed(der.expose_secret()).unwrap();
        prop_assert_eq!(back.algorithm, alg);
        prop_assert_eq!(back.version, 0);
        prop_assert_eq!(back.seed.expose_secret(), &seed);
        prop_assert!(back.embedded_public_key.is_none());
    }

    /// Any accepted v1 (no embedded public key) private key re-encodes to the same bytes.
    #[test]
    fn pkcs8_v1_accepts_only_canonical_der(alg in seed_algorithm(), m in any_mutation()) {
        let valid = encode_pkcs8_seed(alg, &vec![7; seed_len(alg)]).unwrap();
        let der = apply(&m, valid.expose_secret());
        if let Ok(k) = decode_pkcs8_seed(&der)
            && k.version == 0
        {
            let again = encode_pkcs8_seed(k.algorithm, k.seed.expose_secret()).unwrap();
            prop_assert_eq!(again.expose_secret(), &der);
        }
    }

    /// Truncating a valid encoding never yields a valid key.
    #[test]
    fn truncations_are_rejected(alg in seed_algorithm(), cut in any::<usize>()) {
        let valid = encode_pkcs8_seed(alg, &vec![1; seed_len(alg)]).unwrap();
        let v = valid.expose_secret();
        let keep = cut % v.len();
        prop_assert!(decode_pkcs8_seed(&v[..keep]).is_err());
    }
}

// ---------------------------------------------------------------------------------------- policy

fn descriptor() -> ProviderDescriptor {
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

/// Every (algorithm, operation) pair that an operational Allow rule may name, per the validation
/// rules in `Policy::new`. Generating rules from this set keeps most generated documents valid, so
/// the property below is exercised on real grants rather than vacuously.
fn allowable_pairs() -> Vec<(Algorithm, Operation)> {
    let mut pairs = Vec::new();
    for a in Algorithm::ALL {
        for o in Operation::ALL {
            if !o.applies_to(a.family()) {
                continue;
            }
            let ok = match registry::classification(a) {
                Classification::Approved | Classification::ApprovedRestricted => true,
                Classification::LegacyReadOnly | Classification::Deprecated => {
                    o.direction() == Direction::Consuming
                }
                _ => false,
            };
            if ok {
                pairs.push((a, o));
            }
        }
    }
    pairs
}

/// A rule list with no duplicate or conflicting (algorithm, operation, effect) entries. Allow rules
/// come from `allowable_pairs`; Deny rules may name any applicable pair.
fn any_rules() -> impl Strategy<Value = Vec<Rule>> {
    let pairs = allowable_pairs();
    let n = pairs.len();
    proptest::collection::vec((0..n, any::<bool>()), 0..24).prop_map(move |picks| {
        let mut seen: Vec<(Algorithm, Operation)> = Vec::new();
        let mut rules = Vec::new();
        for (i, deny) in picks {
            let (algorithm, op) = pairs[i];
            if seen.contains(&(algorithm, op)) {
                continue;
            }
            seen.push((algorithm, op));
            rules.push(Rule {
                effect: if deny { Effect::Deny } else { Effect::Allow },
                algorithm,
                operations: vec![op],
            });
        }
        rules
    })
}

fn document(rules: Vec<Rule>, min_category: u8) -> PolicyDocument {
    PolicyDocument {
        id: "prop".into(),
        version: 1,
        mode: Mode::Operational,
        min_category,
        providers: vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        rules,
        allow_seal_with_imported_symmetric_key: false,
        not_after: None,
    }
}

fn covers(rules: &[Rule], effect: Effect, alg: Algorithm, op: Operation) -> bool {
    rules
        .iter()
        .any(|r| r.effect == effect && r.algorithm == alg && r.operations.contains(&op))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// For every policy that validates and every request:
    /// - Allow implies an Allow rule names exactly this (algorithm, operation);
    /// - Allow implies no Deny rule names it;
    /// - the grant is bound to the requested algorithm, operation and provider;
    /// - evaluation is a pure function of its inputs.
    #[test]
    fn policy_grants_only_what_a_rule_allows(
        rules in any_rules(),
        min_category in 1u8..=5,
        target in any::<prop::sample::Index>(),
        random_alg in any_algorithm(),
        random_op in any_operation(),
        aim_at_rule in any::<bool>(),
        state in any_state(),
        imported in any::<bool>(),
    ) {
        // Half the requests name a pair some rule covers; the rest are arbitrary.
        let (alg, op) = match (aim_at_rule, rules.is_empty()) {
            (true, false) => {
                let r = &rules[target.index(rules.len())];
                (r.algorithm, r.operations[0])
            }
            _ => (random_alg, random_op),
        };
        let policy = Policy::new(document(rules.clone(), min_category));
        prop_assert!(policy.is_ok(), "generator produced an invalid policy: {:?}", policy.err());
        let policy = policy.unwrap();
        let d = descriptor();
        let needs_key = !matches!(
            op,
            Operation::GenerateKey | Operation::ImportPublicKey | Operation::ImportPrivateKey | Operation::Digest
        );
        let request = Request {
            algorithm: alg,
            operation: op,
            provider: &d,
            key: needs_key.then_some(KeyContext {
                algorithm: alg,
                state,
                origin: if imported { KeyOrigin::Imported } else { KeyOrigin::Generated },
            }),
            now: None,
        };
        let decision = policy.evaluate(&request);
        prop_assert_eq!(&decision, &policy.evaluate(&request));
        if let Decision::Allow(grant) = decision {
            prop_assert!(covers(&rules, Effect::Allow, alg, op), "allowed without an Allow rule");
            prop_assert!(!covers(&rules, Effect::Deny, alg, op), "Deny did not override");
            prop_assert!(grant.covers(OPENSSL, alg, op));
            prop_assert_eq!(grant.algorithm(), alg);
            prop_assert_eq!(grant.operation(), op);
        }
    }
}

// ------------------------------------------------------------------------------------- lifecycle

proptest! {
    /// Once a key is Retired, Revoked, Compromised or Destroyed, no sequence of accepted transitions,
    /// by any mix of actors, returns it to Generated, Active or Retiring (NK-INV-014).
    #[test]
    fn lifecycle_is_monotone_over_paths(
        steps in proptest::collection::vec((any_state(), any_actor()), 0..32),
    ) {
        let in_service = |s: KeyState| matches!(s, KeyState::Generated | KeyState::Active | KeyState::Retiring);
        let mut state = KeyState::Generated;
        let mut left_service = false;
        for (to, actor) in steps {
            if let Ok(next) = transition(state, to, actor) {
                prop_assert_eq!(next, to);
                state = next;
            }
            left_service |= !in_service(state);
            prop_assert!(!(left_service && in_service(state)), "returned to service: {state:?}");
        }
    }

    /// Untrusted input can never activate a key.
    #[test]
    fn untrusted_actor_never_activates(from in any_state()) {
        prop_assert!(transition(from, KeyState::Active, Actor::Untrusted).is_err());
    }
}

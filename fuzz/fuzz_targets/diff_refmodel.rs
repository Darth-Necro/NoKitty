//! Differential fuzzing of the strict decoders: `nokitty-core` against the executable reference
//! model it was ported from (`reference-models/nokitty-refmodel`). For the same bytes, both must
//! accept or both must reject, and accepted values must agree. Any disagreement is either a porting
//! defect or an intended divergence. Intended divergences are listed in `fuzz/README.md`, and are
//! excluded here only by an explicit, commented branch.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nokitty_core as core_;
use nokitty_refmodel as model;

fuzz_target!(|data: &[u8]| {
    // OBJECT IDENTIFIER.
    let c = core_::oid::decode(data).ok();
    let m = model::oid::decode(data).ok();
    assert_eq!(c, m, "oid::decode disagrees");
    let c = core_::oid::algorithm_from_der(data)
        .ok()
        .map(|a| a.canonical_id());
    let m = model::oid::algorithm_from_der(data)
        .ok()
        .map(|a| a.canonical_id());
    assert_eq!(c, m, "oid::algorithm_from_der disagrees");

    // SubjectPublicKeyInfo.
    let c = core_::key_formats::decode_spki(data)
        .ok()
        .map(|k| (k.algorithm.canonical_id(), k.key));
    let m = model::key_formats::decode_spki(data)
        .ok()
        .map(|k| (k.algorithm.canonical_id(), k.key));
    assert_eq!(c, m, "decode_spki disagrees");

    // Seed-only PKCS#8.
    let c = core_::key_formats::decode_pkcs8_seed(data).ok().map(|k| {
        (
            k.algorithm.canonical_id(),
            k.version,
            k.seed.expose_secret().clone(),
            k.embedded_public_key,
        )
    });
    let m = model::key_formats::decode_pkcs8_seed(data).ok().map(|k| {
        (
            k.algorithm.canonical_id(),
            k.version,
            k.seed.expose_secret().clone(),
            k.embedded_public_key,
        )
    });
    assert_eq!(c, m, "decode_pkcs8_seed disagrees");

    oid_encode(data);
    policy_evaluate(data);
});

/// `oid::encode` on arcs read from the input. Intended divergence D-1 (`fuzz/README.md`): the core
/// returns an error where the model panics or wraps, so arcs are compared only where the core accepts,
/// and the model is not called on input the core rejects.
fn oid_encode(data: &[u8]) {
    let Some(&shift) = data.first() else {
        return;
    };
    let arcs: Vec<u64> = data
        .chunks_exact(8)
        .take(12)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8])) >> (shift % 64))
        .collect();
    if let Ok(c) = core_::oid::encode(&arcs) {
        assert_eq!(c, model::oid::encode(&arcs), "oid::encode disagrees");
        assert_eq!(core_::oid::decode(&c).ok(), Some(arcs), "oid round trip");
    }
}

/// `Policy::evaluate` of the built-in default operational profile, for an (algorithm, operation, key,
/// provider version, capability) tuple chosen by the input. Grants are compared field by field and
/// denials by reason. Named defaults (D-3) are not read by `evaluate` and are not compared.
fn policy_evaluate(data: &[u8]) {
    use core_::policy as cp;
    use model::policy as mp;
    let [a, o, k, s, g, v0, v1, v2, cap, ..] = *data else {
        return;
    };
    let ai = usize::from(a) % core_::ids::Algorithm::ALL.len();
    let oi = usize::from(o) % core_::ids::Operation::ALL.len();
    let (ca, ma) = (
        core_::ids::Algorithm::ALL[ai],
        model::ids::Algorithm::ALL[ai],
    );
    let (co, mo) = (
        core_::ids::Operation::ALL[oi],
        model::ids::Operation::ALL[oi],
    );
    assert_eq!(ca.canonical_id(), ma.canonical_id(), "Algorithm::ALL order");
    assert_eq!(format!("{co:?}"), format!("{mo:?}"), "Operation::ALL order");

    use core_::key_lifecycle::KeyState as CS;
    use model::key_lifecycle::KeyState as MS;
    let states = [
        (CS::Generated, MS::Generated),
        (CS::Active, MS::Active),
        (CS::Retiring, MS::Retiring),
        (CS::Retired, MS::Retired),
        (CS::Revoked, MS::Revoked),
        (CS::Compromised, MS::Compromised),
        (CS::Destroyed, MS::Destroyed),
    ];
    let (cs, ms) = states[usize::from(s) % states.len()];
    // The key's own algorithm is either the requested one or another, chosen by the input.
    let ki = if k & 1 == 0 {
        ai
    } else {
        usize::from(k >> 1) % core_::ids::Algorithm::ALL.len()
    };
    let (cg, mg) = if g & 1 == 0 {
        (cp::KeyOrigin::Generated, mp::KeyOrigin::Generated)
    } else {
        (cp::KeyOrigin::Imported, mp::KeyOrigin::Imported)
    };
    let ckey = (k & 0x80 == 0).then_some(cp::KeyContext {
        algorithm: core_::ids::Algorithm::ALL[ki],
        state: cs,
        origin: cg,
    });
    let mkey = (k & 0x80 == 0).then_some(mp::KeyContext {
        algorithm: model::ids::Algorithm::ALL[ki],
        state: ms,
        origin: mg,
    });
    let version = (u32::from(v0 % 6), u32::from(v1 % 8), u32::from(v2));
    // Full capability set, minus the requested pair when `cap` is odd.
    let pairs = |skip: bool| {
        core_::ids::Algorithm::ALL
            .iter()
            .enumerate()
            .flat_map(|(i, &a)| {
                core_::ids::Operation::ALL
                    .iter()
                    .enumerate()
                    .filter(move |&(_, &o)| o.applies_to(a.family()))
                    .map(move |(j, _)| (i, j))
            })
            .filter(move |&(i, j)| !(skip && i == ai && j == oi))
            .collect::<Vec<_>>()
    };
    let caps = pairs(cap & 1 == 1);
    let cd = cp::ProviderDescriptor {
        id: cp::OPENSSL,
        version: cp::Version(version.0, version.1, version.2),
        class: cp::ProviderClass::Operational,
        capabilities: caps
            .iter()
            .map(|&(i, j)| (core_::ids::Algorithm::ALL[i], core_::ids::Operation::ALL[j]))
            .collect(),
    };
    let md = mp::ProviderDescriptor {
        id: mp::OPENSSL,
        version: mp::Version(version.0, version.1, version.2),
        class: mp::ProviderClass::Operational,
        capabilities: caps
            .iter()
            .map(|&(i, j)| (model::ids::Algorithm::ALL[i], model::ids::Operation::ALL[j]))
            .collect(),
    };
    let c = cp::default_operational().evaluate(&cp::Request {
        algorithm: ca,
        operation: co,
        provider: &cd,
        key: ckey,
        now: None,
    });
    let m = mp::default_operational().evaluate(&mp::Request {
        algorithm: ma,
        operation: mo,
        provider: &md,
        key: mkey,
        now: None,
    });
    match (c, m) {
        (cp::Decision::Allow(c), mp::Decision::Allow(m)) => {
            assert_eq!(c.policy_id(), m.policy_id(), "grant policy id");
            assert_eq!(
                c.policy_version(),
                m.policy_version(),
                "grant policy version"
            );
            assert_eq!(
                c.algorithm().canonical_id(),
                m.algorithm().canonical_id(),
                "grant algorithm"
            );
            assert_eq!(
                format!("{:?}", c.operation()),
                format!("{:?}", m.operation()),
                "grant op"
            );
            assert_eq!(c.provider().0, m.provider().0, "grant provider");
        }
        (cp::Decision::Deny(c), mp::Decision::Deny(m)) => {
            assert_eq!(format!("{c:?}"), format!("{m:?}"), "deny reason");
        }
        (c, m) => panic!("policy evaluate disagrees: core {c:?}, model {m:?}"),
    }
}

//! Initialization self-tests: a capability is reported only if a round trip for it succeeded.
use super::{DSAS, KEMS, OqsProvider};
use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{
    Decision, Effect, Grant, KeyContext, KeyOrigin, LIBOQS, Mode, Policy, PolicyDocument,
    ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule, Version, VersionRange,
};
use nokitty_core::provider::{KemOps, Provider, SignatureContext, SignatureOps};

static ANY_VERSION: &[VersionRange] = &[VersionRange {
    min: Version(0, 0, 0),
    max_exclusive: Version(u32::MAX, 0, 0),
}];

fn init_err(what: &'static str) -> Error {
    Error::new(ErrorKind::ProviderInitialization, what)
}

fn kem_ops() -> Vec<Operation> {
    use Operation::{
        Decapsulate, Encapsulate, ExportPrivateKey, ExportPublicKey, GenerateKey, ImportPrivateKey,
        ImportPublicKey,
    };
    vec![
        GenerateKey,
        ImportPublicKey,
        ImportPrivateKey,
        ExportPublicKey,
        ExportPrivateKey,
        Encapsulate,
        Decapsulate,
    ]
}

fn dsa_ops() -> Vec<Operation> {
    use Operation::{ExportPublicKey, GenerateKey, ImportPublicKey, Sign, Verify};
    vec![GenerateKey, ImportPublicKey, ExportPublicKey, Sign, Verify]
}

pub(super) fn run(p: &OqsProvider) -> Result<Vec<(Algorithm, Operation)>, Error> {
    let mut cands: Vec<(Algorithm, Operation)> = Vec::new();
    for a in KEMS {
        cands.extend(kem_ops().into_iter().map(|o| (a, o)));
    }
    for a in DSAS {
        cands.extend(dsa_ops().into_iter().map(|o| (a, o)));
    }
    let rules = KEMS
        .iter()
        .map(|&a| (a, kem_ops()))
        .chain(DSAS.iter().map(|&a| (a, dsa_ops())))
        .map(|(a, ops)| Rule {
            effect: Effect::Allow,
            algorithm: a,
            operations: ops,
        })
        .collect();
    let policy = Policy::new(PolicyDocument {
        id: "nokitty-oqs-selftest".into(),
        version: 1,
        mode: Mode::Research,
        min_category: 1,
        providers: vec![ProviderRequirement {
            id: LIBOQS,
            class: ProviderClass::Research,
            accepted: ANY_VERSION,
        }],
        rules,
        allow_seal_with_imported_symmetric_key: false,
        not_after: None,
    })
    .map_err(|_| init_err("self-test policy rejected"))?;
    let desc = ProviderDescriptor {
        id: LIBOQS,
        version: p.identity().implementation_version,
        class: ProviderClass::Research,
        capabilities: cands,
    };
    let g = |a: Algorithm, o: Operation| -> Result<Grant, Error> {
        let needs = !matches!(
            o,
            Operation::GenerateKey | Operation::ImportPublicKey | Operation::ImportPrivateKey
        );
        let key = needs.then_some(KeyContext {
            algorithm: a,
            state: KeyState::Active,
            origin: KeyOrigin::Generated,
        });
        match policy.evaluate(&Request {
            algorithm: a,
            operation: o,
            provider: &desc,
            key,
            now: None,
        }) {
            Decision::Allow(gr) => Ok(gr),
            Decision::Deny(_) => Err(init_err("self-test grant denied")),
        }
    };
    let mut passed = Vec::new();
    for a in KEMS {
        if kem_round_trip(p, a, &g).is_ok() {
            passed.extend(kem_ops().into_iter().map(|o| (a, o)));
        }
    }
    for a in DSAS {
        if dsa_round_trip(p, a, &g).is_ok() {
            passed.extend(dsa_ops().into_iter().map(|o| (a, o)));
        }
    }
    Ok(passed)
}

type GrantFn<'a> = dyn Fn(Algorithm, Operation) -> Result<Grant, Error> + 'a;

fn kem_round_trip(p: &OqsProvider, a: Algorithm, g: &GrantFn<'_>) -> Result<(), Error> {
    let kp = KemOps::generate(p, &g(a, Operation::GenerateKey)?, a)?;
    let ek = p.export_encapsulation_key(&g(a, Operation::ExportPublicKey)?, kp.public.as_ref())?;
    let imported = p.import_encapsulation_key(&g(a, Operation::ImportPublicKey)?, a, &ek)?;
    let (ct, s1) = p.encapsulate(&g(a, Operation::Encapsulate)?, imported.as_ref())?;
    let s2 = p.decapsulate(&g(a, Operation::Decapsulate)?, kp.private.as_ref(), &ct)?;
    if s1.expose_secret() != s2.expose_secret() {
        return Err(init_err("ML-KEM round trip mismatch"));
    }
    // Seed import (derandomized keygen) must be reproducible and the seed must be returned as given.
    let seed = nokitty_core::provider::Secret::new([0x11u8; 64]);
    let k1 = p.import_decapsulation_key_seed(&g(a, Operation::ImportPrivateKey)?, a, &seed)?;
    let k2 = p.import_decapsulation_key_seed(&g(a, Operation::ImportPrivateKey)?, a, &seed)?;
    let e1 = p.export_encapsulation_key(&g(a, Operation::ExportPublicKey)?, k1.as_ref())?;
    let e2 = p.export_encapsulation_key(&g(a, Operation::ExportPublicKey)?, k2.as_ref())?;
    let back = p.export_decapsulation_key_seed(&g(a, Operation::ExportPrivateKey)?, k1.as_ref())?;
    if e1 != e2 || back.expose_secret() != seed.expose_secret() {
        return Err(init_err("ML-KEM seed import is not reproducible"));
    }
    Ok(())
}

fn dsa_round_trip(p: &OqsProvider, a: Algorithm, g: &GrantFn<'_>) -> Result<(), Error> {
    let ctx = SignatureContext::new(b"nokitty-selftest")?;
    let kp = SignatureOps::generate(p, &g(a, Operation::GenerateKey)?, a)?;
    let s = p.sign(&g(a, Operation::Sign)?, kp.private.as_ref(), b"m", &ctx)?;
    p.verify(
        &g(a, Operation::Verify)?,
        kp.public.as_ref(),
        b"m",
        &ctx,
        &s,
    )?;
    if p.verify(
        &g(a, Operation::Verify)?,
        kp.public.as_ref(),
        b"n",
        &ctx,
        &s,
    )
    .is_ok()
    {
        return Err(init_err("ML-DSA accepted a wrong message"));
    }
    Ok(())
}

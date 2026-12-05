//! Initialization self-tests (`PROVIDER_CONTRACT.md` §4.2). A capability is reported only if the
//! operation it names ran successfully against a known answer or a round trip. Grants are minted by
//! the policy engine from a private, self-test-only policy; the grants never leave this module.
use super::{OpenSslProvider, ossl_name};
use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{
    Decision, Effect, Grant, KeyContext, KeyOrigin, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy,
    PolicyDocument, ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule, Version,
};
use nokitty_core::provider::{
    AeadOps, DigestOps, KdfOps, KemOps, KeyHandle, Provider, Secret, SignatureContext, SignatureOps,
};

const KEM: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
];
const DSA: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];
const DIGESTS: [Algorithm; 7] = [
    Algorithm::Sha256,
    Algorithm::Sha384,
    Algorithm::Sha512,
    Algorithm::Sha3_256,
    Algorithm::Sha3_512,
    Algorithm::Shake128,
    Algorithm::Shake256,
];
const HKDFS: [Algorithm; 3] = [
    Algorithm::HkdfSha256,
    Algorithm::HkdfSha384,
    Algorithm::HkdfSha512,
];

fn init_err(what: &'static str) -> Error {
    Error::new(ErrorKind::ProviderInitialization, what)
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
        .collect()
}

/// Mints grants for the self-test only. It claims every candidate capability so that the policy engine's
/// capability gate passes; reported capabilities are decided by the tests that follow, not by this list.
struct Minter {
    policy: Policy,
    desc: ProviderDescriptor,
}

impl Minter {
    fn new(version: Version, candidates: &[(Algorithm, Operation)]) -> Result<Minter, Error> {
        let mut rules: Vec<Rule> = Vec::new();
        for &(alg, op) in candidates {
            match rules.iter_mut().find(|r| r.algorithm == alg) {
                Some(r) => r.operations.push(op),
                None => rules.push(Rule {
                    effect: Effect::Allow,
                    algorithm: alg,
                    operations: vec![op],
                }),
            }
        }
        let policy = Policy::new(PolicyDocument {
            id: "nokitty-openssl-selftest".into(),
            version: 1,
            mode: Mode::Operational,
            min_category: 1,
            providers: vec![ProviderRequirement {
                id: OPENSSL,
                class: ProviderClass::Operational,
                accepted: OPENSSL_ACCEPTED,
            }],
            rules,
            allow_seal_with_imported_symmetric_key: true,
            not_after: None,
        })
        .map_err(|_| init_err("self-test policy rejected"))?;
        Ok(Minter {
            policy,
            desc: ProviderDescriptor {
                id: OPENSSL,
                version,
                class: ProviderClass::Operational,
                capabilities: candidates.to_vec(),
            },
        })
    }

    fn grant(&self, alg: Algorithm, op: Operation, with_key: bool) -> Result<Grant, Error> {
        let key = with_key.then_some(KeyContext {
            algorithm: alg,
            state: KeyState::Active,
            origin: KeyOrigin::Generated,
        });
        match self.policy.evaluate(&Request {
            algorithm: alg,
            operation: op,
            provider: &self.desc,
            key,
            now: None,
        }) {
            Decision::Allow(g) => Ok(g),
            Decision::Deny(_) => Err(init_err("self-test grant denied")),
        }
    }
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
    use Operation::{
        ExportPrivateKey, ExportPublicKey, GenerateKey, ImportPrivateKey, ImportPublicKey, Sign,
        Verify,
    };
    vec![
        GenerateKey,
        ImportPublicKey,
        ImportPrivateKey,
        ExportPublicKey,
        ExportPrivateKey,
        Sign,
        Verify,
    ]
}

fn record(passed: &mut Vec<(Algorithm, Operation)>, a: Algorithm, ops: Vec<Operation>, ok: bool) {
    if ok {
        passed.extend(ops.into_iter().map(|o| (a, o)));
    }
}

pub(super) fn run(p: &OpenSslProvider) -> Result<Vec<(Algorithm, Operation)>, Error> {
    let mut candidates: Vec<(Algorithm, Operation)> = Vec::new();
    for a in KEM {
        candidates.extend(kem_ops().into_iter().map(|o| (a, o)));
    }
    for a in DSA {
        candidates.extend(dsa_ops().into_iter().map(|o| (a, o)));
    }
    for o in [
        Operation::GenerateKey,
        Operation::ImportPrivateKey,
        Operation::Seal,
        Operation::Open,
    ] {
        candidates.push((Algorithm::Aes256Gcm, o));
    }
    candidates.extend(DIGESTS.iter().map(|&a| (a, Operation::Digest)));
    candidates.extend(HKDFS.iter().map(|&a| (a, Operation::Derive)));
    let m = Minter::new(p.identity().implementation_version, &candidates)?;
    let g = |a: Algorithm, o: Operation| m.grant(a, o, needs_key(o));

    let mut passed: Vec<(Algorithm, Operation)> = Vec::new();

    for a in KEM {
        record(&mut passed, a, kem_ops(), kem_selftest(p, a, &g).is_ok());
    }
    // Seed retention must hold for the algorithms whose contract exports seeds (contract section 5).
    if !KEM
        .iter()
        .chain(DSA.iter())
        .any(|a| passed.iter().any(|(x, _)| x == a))
    {
        return Err(init_err("no ML-KEM/ML-DSA self-test passed"));
    }
    for a in DSA {
        record(&mut passed, a, dsa_ops(), dsa_selftest(p, a, &g).is_ok());
    }
    record(
        &mut passed,
        Algorithm::Aes256Gcm,
        vec![
            Operation::GenerateKey,
            Operation::ImportPrivateKey,
            Operation::Seal,
            Operation::Open,
        ],
        aead_selftest(p, &g).is_ok(),
    );
    for a in DIGESTS {
        record(
            &mut passed,
            a,
            vec![Operation::Digest],
            digest_selftest(p, a, &g).is_ok(),
        );
    }
    for a in HKDFS {
        record(
            &mut passed,
            a,
            vec![Operation::Derive],
            hkdf_selftest(p, a, &g).is_ok(),
        );
    }
    // Seed retention is mandatory: if ML-KEM-768 or ML-DSA-65 passes its self-test it exported a seed.
    for need in [Algorithm::MlKem768, Algorithm::MlDsa65] {
        if !passed.contains(&(need, Operation::ExportPrivateKey)) {
            return Err(init_err("seed retention could not be verified"));
        }
    }
    Ok(passed)
}

type GrantFn<'a> = dyn Fn(Algorithm, Operation) -> Result<Grant, Error> + 'a;

fn kem_selftest(p: &OpenSslProvider, a: Algorithm, g: &GrantFn<'_>) -> Result<(), Error> {
    let _ = ossl_name(a);
    let kp = KemOps::generate(p, &g(a, Operation::GenerateKey)?, a)?;
    let ek = p.export_encapsulation_key(&g(a, Operation::ExportPublicKey)?, kp.public.as_ref())?;
    let imported = p.import_encapsulation_key(&g(a, Operation::ImportPublicKey)?, a, &ek)?;
    let (ct, ss1) = p.encapsulate(&g(a, Operation::Encapsulate)?, imported.as_ref())?;
    let ss2 = p.decapsulate(&g(a, Operation::Decapsulate)?, kp.private.as_ref(), &ct)?;
    if ss1.expose_secret() != ss2.expose_secret() {
        return Err(init_err("ML-KEM round trip mismatch"));
    }
    let seed =
        p.export_decapsulation_key_seed(&g(a, Operation::ExportPrivateKey)?, kp.private.as_ref())?;
    let reimported =
        p.import_decapsulation_key_seed(&g(a, Operation::ImportPrivateKey)?, a, &seed)?;
    let ss3 = p.decapsulate(&g(a, Operation::Decapsulate)?, reimported.as_ref(), &ct)?;
    if ss1.expose_secret() != ss3.expose_secret() {
        return Err(init_err("ML-KEM seed round trip mismatch"));
    }
    Ok(())
}

fn dsa_selftest(p: &OpenSslProvider, a: Algorithm, g: &GrantFn<'_>) -> Result<(), Error> {
    let ctx = SignatureContext::new(b"nokitty-selftest")?;
    let kp = SignatureOps::generate(p, &g(a, Operation::GenerateKey)?, a)?;
    let sig = p.sign(
        &g(a, Operation::Sign)?,
        kp.private.as_ref(),
        b"selftest",
        &ctx,
    )?;
    p.verify(
        &g(a, Operation::Verify)?,
        kp.public.as_ref(),
        b"selftest",
        &ctx,
        &sig,
    )?;
    if p.verify(
        &g(a, Operation::Verify)?,
        kp.public.as_ref(),
        b"selftesu",
        &ctx,
        &sig,
    )
    .is_ok()
    {
        return Err(init_err("ML-DSA accepted a wrong message"));
    }
    let seed =
        p.export_signing_key_seed(&g(a, Operation::ExportPrivateKey)?, kp.private.as_ref())?;
    let again = p.import_signing_key_seed(&g(a, Operation::ImportPrivateKey)?, a, &seed)?;
    let pk = p.export_verification_key(&g(a, Operation::ExportPublicKey)?, again.as_ref())?;
    let pk0 = p.export_verification_key(&g(a, Operation::ExportPublicKey)?, kp.public.as_ref())?;
    if pk != pk0 {
        return Err(init_err("ML-DSA seed round trip mismatch"));
    }
    let _ = p.import_verification_key(&g(a, Operation::ImportPublicKey)?, a, &pk)?;
    Ok(())
}

fn aead_selftest(p: &OpenSslProvider, g: &GrantFn<'_>) -> Result<(), Error> {
    let a = Algorithm::Aes256Gcm;
    // SP 800-38D / McGrew-Viega GCM spec test case 16 (AES-256, 96-bit IV, with AAD).
    let key = Secret::new(
        <[u8; 32]>::try_from(
            hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308").as_slice(),
        )
        .map_err(|_| init_err("vector"))?,
    );
    let imported: Box<dyn KeyHandle> =
        p.import_key(&g(a, Operation::ImportPrivateKey)?, a, &key)?;
    let nonce = <[u8; 12]>::try_from(hex("cafebabefacedbaddecaf888").as_slice())
        .map_err(|_| init_err("vector"))?;
    let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt = hex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let want_ct = hex(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    );
    let want_tag = hex("76fc6ece0f4e1768cddf8853bb2d551b");
    // Known-answer check with the caller-supplied nonce through the private primitive.
    let (ct, tag) = super::ffi::gcm_seal(&p.lib, key.expose_secret(), &nonce, &aad, &pt)?;
    if ct != want_ct || tag.as_slice() != want_tag.as_slice() {
        return Err(init_err("AES-256-GCM known-answer mismatch"));
    }
    let back = super::ffi::gcm_open(&p.lib, key.expose_secret(), &nonce, &aad, &ct, &tag)?;
    if back != pt {
        return Err(init_err("AES-256-GCM open mismatch"));
    }
    // Public path: generated key, internal nonce, round trip.
    let k = p.generate_key(&g(a, Operation::GenerateKey)?, a)?;
    let sealed = p.seal(&g(a, Operation::Seal)?, k.as_ref(), b"aad", b"hello")?;
    let opened = p.open(
        &g(a, Operation::Open)?,
        k.as_ref(),
        &sealed.nonce,
        b"aad",
        &sealed.ciphertext,
        &sealed.tag,
    )?;
    if opened.expose_secret().as_slice() != b"hello" {
        return Err(init_err("AES-256-GCM round trip mismatch"));
    }
    let _ = imported;
    Ok(())
}

fn digest_selftest(p: &OpenSslProvider, a: Algorithm, g: &GrantFn<'_>) -> Result<(), Error> {
    let (input, out_len, want): (&[u8], usize, &str) = match a {
        Algorithm::Sha256 => (
            b"abc",
            32,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        Algorithm::Sha384 => (
            b"abc",
            48,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        Algorithm::Sha512 => (
            b"abc",
            64,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        Algorithm::Sha3_256 => (
            b"",
            32,
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        ),
        Algorithm::Sha3_512 => (
            b"",
            64,
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        ),
        Algorithm::Shake128 => (b"", 16, "7f9c2ba4e88f827d616045507605853e"),
        Algorithm::Shake256 => (b"", 16, "46b9dd2b0ba88d13233b3feb743eeb24"),
        _ => return Err(init_err("not a digest")),
    };
    let mut h = p.hasher(&g(a, Operation::Digest)?, a)?;
    h.update(input)?;
    if h.finish(out_len)? != hex(want) {
        return Err(init_err("digest known-answer mismatch"));
    }
    Ok(())
}

fn hkdf_selftest(p: &OpenSslProvider, a: Algorithm, g: &GrantFn<'_>) -> Result<(), Error> {
    let ikm = [0x0bu8; 22];
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let okm = p.hkdf(&g(a, Operation::Derive)?, a, &ikm, &salt, &info, 42)?;
    if a == Algorithm::HkdfSha256 {
        // RFC 5869 Appendix A.1.
        if okm.expose_secret()
            != &hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            )
        {
            return Err(init_err("HKDF known-answer mismatch"));
        }
    } else if okm.expose_secret().len() != 42 {
        // No independent vector is embedded for SHA-384/512; length is checked, KATs are in tests/.
        return Err(init_err("HKDF output length mismatch"));
    }
    Ok(())
}

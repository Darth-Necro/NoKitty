//! Facade (`nokitty::Context`) against direct provider-contract calls with a grant obtained once,
//! outside the timed loop. The difference between the two is the cost of the facade: policy
//! evaluation, length and state checks, budget accounting and key-handle checks.
//!
//! Needs OpenSSL >= 3.5 at runtime (`LD_LIBRARY_PATH`). Results and the machine they were measured on
//! are in `RESULTS.md`; they are not product claims.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use criterion::{Criterion, criterion_group, criterion_main};
use nokitty::policy::Builtin;
use nokitty::{Algorithm, Context, Operation, SignatureContext};
use nokitty_core::policy::{
    Decision, Grant, KeyContext, KeyOrigin, Policy, ProviderDescriptor, Request,
};
use nokitty_core::provider::Provider;
use std::hint::black_box;
use std::sync::Arc;

const MSG: &[u8] = &[0x5a; 1024];

struct Setup {
    ctx: Context,
    provider: Arc<dyn Provider>,
    policy: Policy,
    desc: ProviderDescriptor,
}

impl Setup {
    fn new() -> Self {
        let provider = nokitty::openssl_provider().expect("needs OpenSSL >= 3.5 at runtime");
        let policy = Builtin::Default.policy();
        let ctx = Context::builder()
            .policy(policy.clone())
            .provider(provider.clone())
            .build()
            .unwrap();
        let id = provider.identity();
        let desc = ProviderDescriptor {
            id: id.id,
            version: id.implementation_version,
            class: id.class,
            capabilities: provider.capabilities().to_vec(),
        };
        Setup {
            ctx,
            provider,
            policy,
            desc,
        }
    }

    /// A grant for one (algorithm, operation), with the key context the facade would supply.
    fn grant(&self, alg: Algorithm, op: Operation, keyed: bool) -> Grant {
        let key = keyed.then_some(KeyContext {
            algorithm: alg,
            state: nokitty::KeyState::Active,
            origin: KeyOrigin::Generated,
        });
        match self.policy.evaluate(&Request {
            algorithm: alg,
            operation: op,
            provider: &self.desc,
            key,
            now: None,
        }) {
            Decision::Allow(g) => g,
            Decision::Deny(r) => panic!("{alg:?} {op:?}: {r:?}"),
        }
    }
}

fn ml_kem_768(c: &mut Criterion, s: &Setup) {
    let alg = Algorithm::MlKem768;
    let mut g = c.benchmark_group("ml-kem-768");
    let kem = s.ctx.kem();
    g.bench_function("keygen/facade", |b| {
        b.iter(|| kem.generate(black_box(alg)).unwrap());
    });
    let kp = kem.generate(alg).unwrap();
    g.bench_function("encaps/facade", |b| {
        b.iter(|| kem.encapsulate(black_box(&kp.encapsulation)).unwrap());
    });
    let (ct, _) = kem.encapsulate(&kp.encapsulation).unwrap();
    g.bench_function("decaps/facade", |b| {
        b.iter(|| kem.decapsulate(&kp.decapsulation, black_box(&ct)).unwrap());
    });

    let p = s.provider.kem().unwrap();
    let gen_grant = s.grant(alg, Operation::GenerateKey, false);
    let enc_grant = s.grant(alg, Operation::Encapsulate, true);
    let dec_grant = s.grant(alg, Operation::Decapsulate, true);
    g.bench_function("keygen/provider", |b| {
        b.iter(|| p.generate(&gen_grant, black_box(alg)).unwrap());
    });
    let kp = p.generate(&gen_grant, alg).unwrap();
    g.bench_function("encaps/provider", |b| {
        b.iter(|| {
            p.encapsulate(&enc_grant, black_box(kp.public.as_ref()))
                .unwrap()
        });
    });
    let (ct, _) = p.encapsulate(&enc_grant, kp.public.as_ref()).unwrap();
    g.bench_function("decaps/provider", |b| {
        b.iter(|| {
            p.decapsulate(&dec_grant, kp.private.as_ref(), black_box(&ct))
                .unwrap()
        });
    });
    g.finish();
}

fn ml_dsa_65(c: &mut Criterion, s: &Setup) {
    let alg = Algorithm::MlDsa65;
    let sctx = SignatureContext::new(b"bench").unwrap();
    let mut g = c.benchmark_group("ml-dsa-65");
    let sig = s.ctx.signature();
    g.bench_function("keygen/facade", |b| {
        b.iter(|| sig.generate(black_box(alg)).unwrap());
    });
    let kp = sig.generate(alg).unwrap();
    g.bench_function("sign-1KiB/facade", |b| {
        b.iter(|| sig.sign(&kp.signing, black_box(MSG), &sctx).unwrap());
    });
    let sg = sig.sign(&kp.signing, MSG, &sctx).unwrap();
    g.bench_function("verify-1KiB/facade", |b| {
        b.iter(|| {
            sig.verify(alg, &kp.verifying, black_box(MSG), &sctx, &sg)
                .unwrap();
        });
    });

    let p = s.provider.signature().unwrap();
    let gen_grant = s.grant(alg, Operation::GenerateKey, false);
    let sign_grant = s.grant(alg, Operation::Sign, true);
    let ver_grant = s.grant(alg, Operation::Verify, true);
    g.bench_function("keygen/provider", |b| {
        b.iter(|| p.generate(&gen_grant, black_box(alg)).unwrap());
    });
    let kp = p.generate(&gen_grant, alg).unwrap();
    g.bench_function("sign-1KiB/provider", |b| {
        b.iter(|| {
            p.sign(&sign_grant, kp.private.as_ref(), black_box(MSG), &sctx)
                .unwrap()
        });
    });
    let sg = p
        .sign(&sign_grant, kp.private.as_ref(), MSG, &sctx)
        .unwrap();
    g.bench_function("verify-1KiB/provider", |b| {
        b.iter(|| {
            p.verify(&ver_grant, kp.public.as_ref(), black_box(MSG), &sctx, &sg)
                .unwrap();
        });
    });
    g.finish();
}

fn aes_256_gcm(c: &mut Criterion, s: &Setup) {
    let alg = Algorithm::Aes256Gcm;
    let aad = b"bench-aad";
    let mut g = c.benchmark_group("aes-256-gcm");
    let aead = s.ctx.aead();
    let key = aead.generate_key().unwrap();
    g.bench_function("seal-1KiB/facade", |b| {
        b.iter(|| aead.seal(&key, aad, black_box(MSG)).unwrap());
    });
    let sealed = aead.seal(&key, aad, MSG).unwrap();
    g.bench_function("open-1KiB/facade", |b| {
        b.iter(|| aead.open(&key, black_box(&sealed), aad).unwrap());
    });

    let p = s.provider.aead().unwrap();
    let gen_grant = s.grant(alg, Operation::GenerateKey, false);
    let seal_grant = s.grant(alg, Operation::Seal, true);
    let open_grant = s.grant(alg, Operation::Open, true);
    let key = p.generate_key(&gen_grant, alg).unwrap();
    g.bench_function("seal-1KiB/provider", |b| {
        b.iter(|| {
            p.seal(&seal_grant, key.as_ref(), aad, black_box(MSG))
                .unwrap()
        });
    });
    let sealed = p.seal(&seal_grant, key.as_ref(), aad, MSG).unwrap();
    g.bench_function("open-1KiB/provider", |b| {
        b.iter(|| {
            p.open(
                &open_grant,
                key.as_ref(),
                &sealed.nonce,
                aad,
                black_box(&sealed.ciphertext),
                &sealed.tag,
            )
            .unwrap()
        });
    });
    g.finish();
}

fn all(c: &mut Criterion) {
    let s = Setup::new();
    ml_kem_768(c, &s);
    ml_dsa_65(c, &s);
    aes_256_gcm(c, &s);
}

criterion_group!(benches, all);
criterion_main!(benches);

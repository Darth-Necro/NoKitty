//! Multi-threaded stress tests for NK-PROV-014 (FFI thread safety).
//!
//! One `Context` and one set of keys are shared by `THREADS` threads, and every thread runs
//! ML-KEM-768 encapsulation/decapsulation, ML-DSA-65 signing/verification, AES-256-GCM seal/open and
//! SHA-256 / SHA3-512 digests at the same time, `ROUNDS` times. Every result is checked against a
//! single-threaded reference computed first on the same objects:
//!
//! - digests are deterministic, so each concurrent digest must equal the reference byte for byte;
//! - ML-KEM encapsulation and ML-DSA signing (hedged) and AES-GCM sealing (random nonce) are
//!   randomized by design, so each concurrent result is checked by the inverse operation instead:
//!   decapsulation recovers the encapsulated secret, the signature verifies (and the
//!   single-threaded reference signature still verifies in every thread), open returns the
//!   plaintext; a ciphertext sealed by one thread is opened by another;
//! - the AEAD key's invocation budget is shared, so the number of invocations used after the run
//!   must equal the exact number of seals performed (no lost or double-counted reservations).
//!
//! These tests need OpenSSL in [3.5.0, 3.6.0) or [4.0.0, 4.2.0) at runtime, so they are `#[ignore]`d
//! and are mandatory in the native job (`scripts/mandatory-tests.txt`). `scripts/ci-tsan.sh` runs
//! them under the thread sanitizer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty::{Algorithm, Context, SignatureContext, openssl_provider, policy::Builtin};
use std::sync::Barrier;

const THREADS: usize = 8;
const ROUNDS: usize = 16;

fn ctx() -> Context {
    Context::builder()
        .policy(Builtin::Default)
        .provider(openssl_provider().expect("OpenSSL provider (needs a supported runtime)"))
        .build()
        .unwrap()
}

/// The shared objects must be shareable across threads by construction (compile-time check).
#[test]
fn shared_facade_objects_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Context>();
    assert_send_sync::<nokitty::SigningKey>();
    assert_send_sync::<nokitty::VerifyingKey>();
    assert_send_sync::<nokitty::EncapsulationKey>();
    assert_send_sync::<nokitty::DecapsulationKey>();
    assert_send_sync::<nokitty::AeadKey>();
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn concurrent_operations_on_one_context_match_single_threaded_results() {
    let c = ctx();
    let sctx = SignatureContext::new(b"nokitty-concurrency").unwrap();
    let msg: &[u8] = b"the same message from every thread";
    let aad: &[u8] = b"nokitty-concurrency-aad";

    // Shared keys, created once.
    let sig_kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let kem_kp = c.kem().generate(Algorithm::MlKem768).unwrap();
    let aead_key = c.aead().generate_key().unwrap();

    // Single-threaded references.
    let ref_sha256 = c.digest().hash(Algorithm::Sha256, msg).unwrap();
    let ref_sha3 = c.digest().hash(Algorithm::Sha3_512, msg).unwrap();
    let ref_sig = c.signature().sign(&sig_kp.signing, msg, &sctx).unwrap();
    c.signature()
        .verify(Algorithm::MlDsa65, &sig_kp.verifying, msg, &sctx, &ref_sig)
        .unwrap();
    let (ref_ct, ref_ss) = c.kem().encapsulate(&kem_kp.encapsulation).unwrap();
    assert_eq!(
        c.kem()
            .decapsulate(&kem_kp.decapsulation, &ref_ct)
            .unwrap()
            .expose_secret(),
        ref_ss.expose_secret()
    );
    let ref_sealed = c.aead().seal(&aead_key, aad, msg).unwrap();
    assert_eq!(
        c.aead()
            .open(&aead_key, &ref_sealed, aad)
            .unwrap()
            .expose_secret(),
        msg
    );
    let seals_before = aead_key.invocations_used();

    let barrier = Barrier::new(THREADS);
    // Each thread returns one ciphertext it sealed, to be opened by a different thread afterwards.
    let sealed_by_thread: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let (c, sctx, sig_kp, kem_kp, aead_key, barrier) =
                    (&c, &sctx, &sig_kp, &kem_kp, &aead_key, &barrier);
                let (ref_sha256, ref_sha3, ref_sig, ref_ct, ref_ss) =
                    (&ref_sha256, &ref_sha3, &ref_sig, &ref_ct, &ref_ss);
                s.spawn(move || {
                    barrier.wait();
                    let mut last = None;
                    for r in 0..ROUNDS {
                        // Digests: exact equality with the reference.
                        assert_eq!(
                            &c.digest().hash(Algorithm::Sha256, msg).unwrap(),
                            ref_sha256
                        );
                        assert_eq!(
                            &c.digest().hash(Algorithm::Sha3_512, msg).unwrap(),
                            ref_sha3
                        );
                        // Streaming digest across two updates equals the one-shot reference.
                        let mut h = c.digest().hasher(Algorithm::Sha256).unwrap();
                        h.update(&msg[..7]).unwrap();
                        h.update(&msg[7..]).unwrap();
                        assert_eq!(&h.finish().unwrap(), ref_sha256);

                        // ML-DSA: fresh signature verifies; reference signature still verifies.
                        let sig = c.signature().sign(&sig_kp.signing, msg, sctx).unwrap();
                        c.signature()
                            .verify(Algorithm::MlDsa65, &sig_kp.verifying, msg, sctx, &sig)
                            .unwrap();
                        c.signature()
                            .verify(Algorithm::MlDsa65, &sig_kp.verifying, msg, sctx, ref_sig)
                            .unwrap();

                        // ML-KEM: fresh encapsulation round-trips; reference ciphertext decapsulates
                        // to the reference secret.
                        let (ct, ss) = c.kem().encapsulate(&kem_kp.encapsulation).unwrap();
                        assert_eq!(
                            c.kem()
                                .decapsulate(&kem_kp.decapsulation, &ct)
                                .unwrap()
                                .expose_secret(),
                            ss.expose_secret()
                        );
                        assert_eq!(
                            c.kem()
                                .decapsulate(&kem_kp.decapsulation, ref_ct)
                                .unwrap()
                                .expose_secret(),
                            ref_ss.expose_secret()
                        );

                        // AES-256-GCM: seal/open with the shared key; per-thread plaintext.
                        let pt = format!("thread {t} round {r}");
                        let sealed = c.aead().seal(aead_key, aad, pt.as_bytes()).unwrap();
                        assert_eq!(
                            c.aead()
                                .open(aead_key, &sealed, aad)
                                .unwrap()
                                .expose_secret(),
                            pt.as_bytes()
                        );
                        last = Some((pt, sealed));
                    }
                    last.unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // Every ciphertext sealed concurrently opens on this thread, and on no other AAD.
    for (pt, sealed) in &sealed_by_thread {
        assert_eq!(
            c.aead()
                .open(&aead_key, sealed, aad)
                .unwrap()
                .expose_secret(),
            pt.as_bytes()
        );
        assert!(c.aead().open(&aead_key, sealed, b"other").is_err());
    }
    // The shared invocation budget counted every concurrent seal exactly once.
    let seals = u64::try_from(THREADS * ROUNDS).unwrap();
    assert_eq!(aead_key.invocations_used(), seals_before + seals);
}

/// `Digest` (behind `Hasher`) is `Send`: a streaming digest created on one thread, updated on a second
/// and finished on a third equals the one-shot digest (`UNSAFE_INVENTORY.md` T-2).
#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn a_hasher_moved_between_threads_matches_the_one_shot_digest() {
    let c = ctx();
    let msg: &[u8] = b"moved between three threads";
    for alg in [Algorithm::Sha256, Algorithm::Sha3_512] {
        let want = c.digest().hash(alg, msg).unwrap();
        let mut h = c.digest().hasher(alg).unwrap();
        h.update(&msg[..5]).unwrap();
        let mut h = std::thread::spawn(move || {
            h.update(&msg[5..12]).unwrap();
            h
        })
        .join()
        .unwrap();
        h.update(&msg[12..]).unwrap();
        let got = std::thread::spawn(move || h.finish().unwrap())
            .join()
            .unwrap();
        assert_eq!(got, want);
    }
}

/// Threads that used a `Context` keep running, and exit, after the last reference to the `Context`
/// has been dropped on another thread. Before the fix for `UNSAFE_INVENTORY.md` T-3 this freed the
/// provider's `OSSL_LIB_CTX` while the workers were alive, and libcrypto leaked each worker's
/// per-thread DRBGs for that context (23,565 bytes in 101 allocations for four threads, reported by
/// the leak sanitizer under `scripts/ci-asan.sh`). The provider now keeps one process-wide context.
#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn worker_threads_may_exit_after_the_context_is_dropped() {
    use std::sync::{Arc, mpsc};
    let c = Arc::new(ctx());
    let (done_tx, done_rx) = mpsc::channel();
    let mut go = Vec::new();
    let mut workers = Vec::new();
    for _ in 0..4 {
        let (go_tx, go_rx) = mpsc::channel::<()>();
        go.push(go_tx);
        let c = Arc::clone(&c);
        let done_tx = done_tx.clone();
        workers.push(std::thread::spawn(move || {
            let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
            let (ct, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
            let ss2 = c.kem().decapsulate(&kp.decapsulation, &ct).unwrap();
            assert_eq!(ss.expose_secret(), ss2.expose_secret());
            let _ = c.digest().hash(Algorithm::Sha256, b"x").unwrap();
            drop((kp, ss, ss2));
            drop(c);
            done_tx.send(()).unwrap();
            // Stay alive until the main thread has dropped the last reference.
            go_rx.recv().unwrap();
        }));
    }
    for _ in 0..4 {
        done_rx.recv().unwrap();
    }
    assert_eq!(Arc::strong_count(&c), 1);
    drop(c); // frees the OSSL_LIB_CTX while the workers are still alive
    for g in go {
        g.send(()).unwrap();
    }
    for w in workers {
        w.join().unwrap();
    }
}

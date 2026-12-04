//! Preliminary timing + size baseline. NOT a product benchmark: shared cloud VM, single thread, wall-clock
//! `Instant`, no CPU pinning, no frequency control, small sample counts. Medians reported with min/max.
use crate::{oqs, ossl};
use std::time::Instant;

fn sample<F: FnMut()>(n: usize, mut f: F) -> (f64, f64, f64) {
    for _ in 0..(n / 10).max(1) {
        f(); // warm-up
    }
    let mut v: Vec<f64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn row(prov: &str, alg: &str, op: &str, n: usize, s: (f64, f64, f64)) {
    println!(
        "{prov:<8} {alg:<20} {op:<10} n={n:<5} median_us={:>10.1} min_us={:>10.1} max_us={:>10.1}",
        s.0, s.1, s.2
    );
}

pub fn run() {
    println!("# environment");
    println!("openssl={} liboqs={}", ossl::version_text(), oqs::version());
    println!(
        "arch={} os={} build_profile={}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        if cfg!(debug_assertions) {
            "DEBUG (invalid for timing)"
        } else {
            "release"
        }
    );
    if let Ok(c) = std::fs::read_to_string("/proc/cpuinfo") {
        if let Some(l) = c.lines().find(|l| l.starts_with("model name")) {
            println!("cpu={}", l.split(':').nth(1).unwrap_or("").trim());
        }
        println!(
            "logical_cpus={}",
            c.lines().filter(|l| l.starts_with("processor")).count()
        );
    }
    println!("# sizes (bytes) and timings (microseconds, per operation)");
    let msg = vec![0x42u8; 1024];
    for alg in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let n = 300;
        let k = ossl::Pkey::generate(alg).unwrap();
        let (ct, _) = k.encapsulate(None).unwrap();
        println!(
            "sizes {alg}: pk={} sk={} ct={} ss=32",
            k.export_pub().unwrap().len(),
            k.export_priv().unwrap().len(),
            ct.len()
        );
        row(
            "openssl",
            alg,
            "keygen",
            n,
            sample(n, || {
                ossl::Pkey::generate(alg).unwrap();
            }),
        );
        row(
            "openssl",
            alg,
            "encaps",
            n,
            sample(n, || {
                k.encapsulate(None).unwrap();
            }),
        );
        row(
            "openssl",
            alg,
            "decaps",
            n,
            sample(n, || {
                k.decapsulate(&ct).unwrap();
            }),
        );
        let q = oqs::Kem::new(alg).unwrap();
        let (pk, sk) = q.keypair().unwrap();
        let (qct, _) = q.encaps(&pk).unwrap();
        row(
            "liboqs",
            alg,
            "keygen",
            n,
            sample(n, || {
                q.keypair().unwrap();
            }),
        );
        row(
            "liboqs",
            alg,
            "encaps",
            n,
            sample(n, || {
                q.encaps(&pk).unwrap();
            }),
        );
        row(
            "liboqs",
            alg,
            "decaps",
            n,
            sample(n, || {
                q.decaps(&qct, sk.expose()).unwrap();
            }),
        );
    }
    for alg in [
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-128s",
    ] {
        let n = if alg.starts_with("SLH") {
            if alg.ends_with('s') {
                5
            } else {
                20
            }
        } else {
            300
        };
        let k = ossl::Pkey::generate(alg).unwrap();
        let sig = k.sign(&msg, None, false).unwrap();
        println!(
            "sizes {alg}: pk={} sk={} sig={}",
            k.export_pub().unwrap().len(),
            k.export_priv().unwrap().len(),
            sig.len()
        );
        row(
            "openssl",
            alg,
            "keygen",
            n,
            sample(n, || {
                ossl::Pkey::generate(alg).unwrap();
            }),
        );
        row(
            "openssl",
            alg,
            "sign",
            n,
            sample(n, || {
                k.sign(&msg, None, false).unwrap();
            }),
        );
        row(
            "openssl",
            alg,
            "verify",
            n,
            sample(n, || {
                assert!(k.verify(&msg, &sig, None).unwrap());
            }),
        );
        if let Some(on) = crate::probes::oqs_sig_name(alg) {
            let s = oqs::Sig::new(&on).unwrap();
            let (pk, sk) = s.keypair().unwrap();
            let qs = s.sign(&msg, None, sk.expose()).unwrap();
            row(
                "liboqs",
                alg,
                "keygen",
                n,
                sample(n, || {
                    s.keypair().unwrap();
                }),
            );
            row(
                "liboqs",
                alg,
                "sign",
                n,
                sample(n, || {
                    s.sign(&msg, None, sk.expose()).unwrap();
                }),
            );
            row(
                "liboqs",
                alg,
                "verify",
                n,
                sample(n, || {
                    assert!(s.verify(&msg, &qs, None, &pk).unwrap());
                }),
            );
        }
    }
    {
        use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};
        let (key, iv, aad) = ([7u8; 32], [9u8; 12], [1u8; 16]);
        let pt = vec![0xA5u8; 1 << 20];
        let mut tag = [0u8; 16];
        let ct = encrypt_aead(Cipher::aes_256_gcm(), &key, Some(&iv), &aad, &pt, &mut tag).unwrap();
        row(
            "openssl",
            "AES-256-GCM",
            "enc 1MiB",
            100,
            sample(100, || {
                let mut t = [0u8; 16];
                encrypt_aead(Cipher::aes_256_gcm(), &key, Some(&iv), &aad, &pt, &mut t).unwrap();
            }),
        );
        row(
            "openssl",
            "AES-256-GCM",
            "dec 1MiB",
            100,
            sample(100, || {
                decrypt_aead(Cipher::aes_256_gcm(), &key, Some(&iv), &aad, &ct, &tag).unwrap();
            }),
        );
    }
}

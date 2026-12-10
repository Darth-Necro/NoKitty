//! Regenerates the committed seed corpora in `fuzz/corpus/<target>/seed-*` from NoKitty's own
//! encoders and from the ML-KEM encapsulation keys in the NIST ACVP keyGen vectors. Seeds are
//! valid encodings; the fuzzer mutates them into near-valid ones.
//!
//! Run from the `fuzz/` directory: `cargo +nightly run --example make_seeds`.
//!
//! For the targets listed in `MINIMIZED`, only the seeds that `cargo fuzz cmin` kept are written; the
//! others add no coverage (fuzz/README.md, "Corpora").

use nokitty_core::ids::Algorithm;
use nokitty_core::key_formats::{encode_pkcs8_seed, encode_spki};
use nokitty_core::oid;
use nokitty_core::pem::{self, LABEL_PRIVATE_KEY, LABEL_PUBLIC_KEY};
use nokitty_core::sizes;
use std::fs;
use std::path::Path;

const SEED_ALGS: [Algorithm; 6] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
    Algorithm::MlDsa44,
    Algorithm::MlDsa65,
    Algorithm::MlDsa87,
];

/// Seeds kept by `cargo fuzz cmin` (2026-12-09). Coverage of the kept set equals that of the full set
/// (lines, regions and functions, `scripts/fuzz-coverage.sh`).
const MINIMIZED: [(&str, &[&str]); 2] = [
    (
        "oid",
        &[
            "ml-kem-512",
            "ml-kem-768",
            "ml-kem-1024",
            "ml-dsa-44",
            "ml-dsa-65",
            "hkdf-sha-256",
            "slh-dsa-sha2-256s",
            "x25519",
            "ed25519",
            "shake128",
        ],
    ),
    (
        "pem",
        &[
            "ml-kem-512-public",
            "ml-kem-768-public",
            "ml-kem-1024-public",
            "ml-kem-1024-private",
            "ml-dsa-65-private",
            "ml-dsa-87-private",
        ],
    ),
];

fn write(target: &str, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    if let Some((_, keep)) = MINIMIZED.iter().find(|(t, _)| *t == target) {
        if !keep.contains(&name) {
            return Ok(());
        }
    }
    let dir = Path::new("corpus").join(target);
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(format!("seed-{name}")), bytes)
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn main() -> std::io::Result<()> {
    for alg in Algorithm::ALL {
        if let Some(arcs) = alg.oid() {
            write(
                "oid",
                alg.canonical_id(),
                &oid::encode(arcs).expect("registered OID"),
            )?;
        }
    }

    // ML-KEM encapsulation keys: one per parameter set from the ACVP keyGen file.
    let vectors = fs::read_to_string("../crates/nokitty/tests/vectors/acvp_mlkem_keygen.txt")?;
    let mut set = String::new();
    let mut seen = Vec::new();
    for line in vectors.lines() {
        if let Some(v) = line.strip_prefix("set = ") {
            set = v.to_owned();
        } else if let Some(v) = line.strip_prefix("ek = ")
            && !seen.contains(&set)
        {
            seen.push(set.clone());
            let alg = SEED_ALGS[..3]
                .iter()
                .copied()
                .find(|a| a.canonical_id() == set)
                .expect("ML-KEM set");
            let ek = hex(v);
            let selector = u8::try_from(SEED_ALGS.iter().position(|a| *a == alg).expect("index"))
                .expect("small");
            let mut input = vec![selector];
            input.extend(&ek);
            write("ek_check", &set, &input)?;
            let der = encode_spki(alg, &ek).expect("ACVP ek passes the check");
            write("spki", &set, &der)?;
            write(
                "pem",
                &format!("{set}-public"),
                pem::encode(LABEL_PUBLIC_KEY, &der)
                    .expect("pem")
                    .expose_secret(),
            )?;
        }
    }

    for alg in SEED_ALGS {
        let seed_len = if sizes::mlkem_sizes(alg).is_some() {
            64
        } else {
            32
        };
        let der = encode_pkcs8_seed(alg, &vec![0x42; seed_len]).expect("seed encodes");
        write("pkcs8", alg.canonical_id(), der.expose_secret())?;
        write(
            "pem",
            &format!("{}-private", alg.canonical_id()),
            pem::encode(LABEL_PRIVATE_KEY, der.expose_secret())
                .expect("pem")
                .expose_secret(),
        )?;
        if let Some((pk_len, _, _)) = sizes::mldsa_sizes(alg) {
            write(
                "spki",
                alg.canonical_id(),
                &encode_spki(alg, &vec![0x17; pk_len]).expect("spki"),
            )?;
        }
    }
    Ok(())
}

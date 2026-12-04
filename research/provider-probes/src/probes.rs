//! The probe suite. Each probe yields an [`Outcome`]; categories are intentionally not interchangeable.
use crate::error::Kind;
use crate::secret::Secret;
use crate::vectors::{self, Rec};
use crate::{hex, oqs, ossl};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// Provider reports the algorithm / operation exists (capability != authorization).
    Capability,
    /// Provider reverses its own operation. Establishes nothing about standards conformance.
    SelfConsistency,
    /// Matches an independently produced vector (NIST ACVP / BoringSSL / RFC) -- see fixtures header.
    KnownAnswer,
    /// One provider consumes the other's output through compatible raw representations.
    Interop,
    /// Rejection / failure behaviour for malformed or tampered input.
    Negative,
    /// Behaviour recorded for the architecture review; no pass/fail expectation is asserted.
    Observation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    /// Informational: recorded behaviour, not an assertion.
    Observed,
    /// Not executed (capability absent); reason in detail.
    Skipped,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub id: String,
    pub category: Category,
    pub provider: &'static str,
    pub alg: String,
    pub status: Status,
    pub detail: String,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<8} {:<16} {:<9} {:<22} {:<34} {}",
            format!("{:?}", self.status).to_uppercase(),
            format!("{:?}", self.category),
            self.provider,
            self.alg,
            self.id,
            self.detail
        )
    }
}

#[derive(Default)]
pub struct Report {
    pub outcomes: Vec<Outcome>,
}

type R = Result<String, String>;
fn e<T: fmt::Display>(x: T) -> String {
    x.to_string()
}
fn ensure(c: bool, m: &str) -> Result<(), String> {
    if c {
        Ok(())
    } else {
        Err(m.to_string())
    }
}

impl Report {
    fn run(
        &mut self,
        id: &str,
        cat: Category,
        prov: &'static str,
        alg: &str,
        f: impl FnOnce() -> R,
    ) {
        let (status, detail) = match f() {
            Ok(d) => (
                if cat == Category::Observation {
                    Status::Observed
                } else {
                    Status::Pass
                },
                d,
            ),
            Err(d) => (Status::Fail, d),
        };
        self.outcomes.push(Outcome {
            id: id.into(),
            category: cat,
            provider: prov,
            alg: alg.into(),
            status,
            detail,
        });
    }
    fn skip(&mut self, id: &str, cat: Category, prov: &'static str, alg: &str, why: &str) {
        self.outcomes.push(Outcome {
            id: id.into(),
            category: cat,
            provider: prov,
            alg: alg.into(),
            status: Status::Skipped,
            detail: why.into(),
        });
    }
    pub fn failures(&self) -> Vec<&Outcome> {
        self.outcomes
            .iter()
            .filter(|o| o.status == Status::Fail)
            .collect()
    }
}

const KEMS: [&str; 3] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
const DSAS: [&str; 3] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

/// Map a NoKitty/NIST identifier to the liboqs identifier compiled into this build (None = not present).
pub fn oqs_sig_name(nk: &str) -> Option<String> {
    let cands: Vec<String> = if let Some(rest) = nk.strip_prefix("SLH-DSA-") {
        vec![format!(
            "SLH_DSA_PURE_{}",
            rest.replace('-', "_").to_uppercase()
        )]
    } else {
        vec![nk.to_string()]
    };
    cands
        .into_iter()
        .find(|c| oqs::sig_algs().iter().any(|a| a == c) && oqs::sig_enabled(c))
}

fn flip(v: &[u8], idx: usize) -> Vec<u8> {
    let mut c = v.to_vec();
    let i = idx % c.len();
    c[i] ^= 0x01;
    c
}

// =============================================================================================
pub fn run_all() -> Report {
    ossl::init();
    oqs::init();
    let mut r = Report::default();
    let recs = vectors::load();
    capability(&mut r);
    mlkem(&mut r, &recs);
    sigs(&mut r, &recs);
    classical(&mut r, &recs);
    lifecycle(&mut r);
    r
}

fn capability(r: &mut Report) {
    r.run("cap.versions", Category::Capability, "both", "-", || {
        Ok(format!(
            "{} (0x{:x}); liboqs {}",
            ossl::version_text(),
            ossl::version_num(),
            oqs::version()
        ))
    });
    for a in ossl::PKEY_ALGS {
        let ok = ossl::pkey_alg_available(a);
        r.outcomes.push(Outcome {
            id: "cap.keymgmt".into(),
            category: Category::Capability,
            provider: "openssl",
            alg: (*a).into(),
            status: if ok { Status::Pass } else { Status::Fail },
            detail: if ok {
                "EVP_PKEY_CTX_new_from_name ok".into()
            } else {
                "unavailable".into()
            },
        });
    }
    for md in [
        "SHA2-256",
        "SHA2-384",
        "SHA2-512",
        "SHA3-256",
        "SHA3-512",
        "SHAKE-128",
        "SHAKE-256",
    ] {
        let ok = ossl::md_available(md);
        r.outcomes.push(Outcome {
            id: "cap.digest".into(),
            category: Category::Capability,
            provider: "openssl",
            alg: md.into(),
            status: if ok { Status::Pass } else { Status::Fail },
            detail: "EVP_MD_fetch".into(),
        });
    }
    for a in KEMS {
        let ok = oqs::kem_enabled(a);
        r.outcomes.push(Outcome {
            id: "cap.kem".into(),
            category: Category::Capability,
            provider: "liboqs",
            alg: a.into(),
            status: if ok { Status::Pass } else { Status::Fail },
            detail: "OQS_KEM_alg_is_enabled".into(),
        });
    }
    for a in DSAS.iter().map(|s| s.to_string()).chain(
        ossl::PKEY_ALGS
            .iter()
            .filter(|a| a.starts_with("SLH"))
            .map(|s| s.to_string()),
    ) {
        let n = oqs_sig_name(&a);
        r.outcomes.push(Outcome {
            id: "cap.sig".into(),
            category: Category::Capability,
            provider: "liboqs",
            alg: a.clone(),
            status: if n.is_some() {
                Status::Pass
            } else {
                Status::Skipped
            },
            detail: n
                .map(|n| format!("liboqs id {n}"))
                .unwrap_or_else(|| "no matching liboqs identifier enabled".into()),
        });
    }
}

// ---------------------------------------------------------------------------------------------
fn mlkem(r: &mut Report, recs: &[Rec]) {
    for alg in KEMS {
        // ---- OpenSSL self-consistency + sizes
        r.run(
            "kem.self",
            Category::SelfConsistency,
            "openssl",
            alg,
            || {
                let k = ossl::Pkey::generate(alg).map_err(e)?;
                let (ct, ss) = k.encapsulate(None).map_err(e)?;
                let ss2 = k.decapsulate(&ct).map_err(e)?;
                ensure(ss.ct_eq(&ss2), "shared secrets differ")?;
                Ok(format!(
                    "pk={} sk={} ct={} ss={}",
                    k.export_pub().map_err(e)?.len(),
                    k.export_priv().map_err(e)?.len(),
                    ct.len(),
                    ss.len()
                ))
            },
        );
        r.run("kem.self", Category::SelfConsistency, "liboqs", alg, || {
            let k = oqs::Kem::new(alg).map_err(e)?;
            let (pk, sk) = k.keypair().map_err(e)?;
            let (ct, ss) = k.encaps(&pk).map_err(e)?;
            let ss2 = k.decaps(&ct, sk.expose()).map_err(e)?;
            ensure(ss.ct_eq(&ss2), "shared secrets differ")?;
            let i = k.info();
            Ok(format!("pk={} sk={} ct={} ss={} seedlen(keypair/encaps)={}/{} nist_level={} ind_cca={} alg_version={}", i.pk, i.sk, i.ct, i.ss, i.keypair_seed, i.encaps_seed, i.nist_level, i.ind_cca, i.version))
        });

        // ---- Known answers (independent vectors)
        for v in vectors::of_kind(recs, "kem-keygen")
            .into_iter()
            .filter(|v| v.alg == alg)
        {
            r.run(
                "kem.kat.keygen(ACVP)",
                Category::KnownAnswer,
                "openssl",
                alg,
                || {
                    let k = ossl::Pkey::generate_from_seed(alg, v.get("seed")).map_err(e)?;
                    ensure(k.export_pub().map_err(e)? == v.get("pub"), "ek mismatch")?;
                    ensure(
                        k.export_priv().map_err(e)?.expose() == v.get("priv"),
                        "dk mismatch",
                    )?;
                    Ok("seed -> ek,dk match ACVP".into())
                },
            );
            r.run(
                "kem.kat.keygen(ACVP)",
                Category::KnownAnswer,
                "liboqs",
                alg,
                || {
                    let k = oqs::Kem::new(alg).map_err(e)?;
                    let (pk, sk) = k.keypair_derand(v.get("seed")).map_err(e)?;
                    ensure(pk == v.get("pub"), "ek mismatch")?;
                    ensure(sk.expose() == v.get("priv"), "dk mismatch")?;
                    Ok("keypair_derand(seed) -> ek,dk match ACVP".into())
                },
            );
        }
        for v in vectors::of_kind(recs, "kem-encap")
            .into_iter()
            .filter(|v| v.alg == alg)
        {
            r.run(
                "kem.kat.encap(ACVP)",
                Category::KnownAnswer,
                "openssl",
                alg,
                || {
                    let pk = ossl::Pkey::from_public(alg, v.get("pub")).map_err(e)?;
                    let (ct, ss) = pk.encapsulate(Some(v.get("entropy"))).map_err(e)?;
                    ensure(
                        ct == v.get("ct") && ss.expose() == v.get("ss"),
                        "ct/ss mismatch",
                    )?;
                    Ok("ek+m -> c,K match ACVP".into())
                },
            );
            r.run(
                "kem.kat.encap(ACVP)",
                Category::KnownAnswer,
                "liboqs",
                alg,
                || {
                    let k = oqs::Kem::new(alg).map_err(e)?;
                    let (ct, ss) = k.encaps_derand(v.get("pub"), v.get("entropy")).map_err(e)?;
                    ensure(
                        ct == v.get("ct") && ss.expose() == v.get("ss"),
                        "ct/ss mismatch",
                    )?;
                    Ok("encaps_derand match ACVP".into())
                },
            );
        }
        for (n, v) in vectors::of_kind(recs, "kem-decap")
            .into_iter()
            .filter(|v| v.alg == alg)
            .enumerate()
        {
            let id = format!("kem.kat.decap(BoringSSL#{n})");
            r.run(&id, Category::KnownAnswer, "openssl", alg, || {
                let k = ossl::Pkey::from_expanded_private(alg, v.get("priv")).map_err(e)?;
                ensure(
                    k.decapsulate(v.get("ct")).map_err(e)?.expose() == v.get("ss"),
                    "ss mismatch",
                )?;
                Ok("dk,c -> K match".into())
            });
            r.run(&id, Category::KnownAnswer, "liboqs", alg, || {
                let k = oqs::Kem::new(alg).map_err(e)?;
                ensure(
                    k.decaps(v.get("ct"), v.get("priv")).map_err(e)?.expose() == v.get("ss"),
                    "ss mismatch",
                )?;
                Ok("dk,c -> K match".into())
            });
        }

        // ---- Cross-provider interoperability (raw FIPS 203 encodings)
        r.run(
            "kem.interop.ossl-keygen/oqs-encaps",
            Category::Interop,
            "both",
            alg,
            || {
                let ok = ossl::Pkey::generate(alg).map_err(e)?;
                let q = oqs::Kem::new(alg).map_err(e)?;
                let (ct, ss) = q.encaps(&ok.export_pub().map_err(e)?).map_err(e)?;
                ensure(ok.decapsulate(&ct).map_err(e)?.ct_eq(&ss), "mismatch")?;
                Ok("OpenSSL keygen -> liboqs encaps -> OpenSSL decaps agree".into())
            },
        );
        r.run(
            "kem.interop.oqs-keygen/ossl-encaps",
            Category::Interop,
            "both",
            alg,
            || {
                let q = oqs::Kem::new(alg).map_err(e)?;
                let (pk, sk) = q.keypair().map_err(e)?;
                let (ct, ss) = ossl::Pkey::from_public(alg, &pk)
                    .map_err(e)?
                    .encapsulate(None)
                    .map_err(e)?;
                ensure(
                    q.decaps(&ct, sk.expose()).map_err(e)?.ct_eq(&ss),
                    "mismatch",
                )?;
                Ok("liboqs keygen -> OpenSSL encaps -> liboqs decaps agree".into())
            },
        );
        r.run(
            "kem.interop.oqs-sk-into-ossl",
            Category::Interop,
            "both",
            alg,
            || {
                let q = oqs::Kem::new(alg).map_err(e)?;
                let (pk, sk) = q.keypair().map_err(e)?;
                let (ct, ss) = q.encaps(&pk).map_err(e)?;
                let ok = ossl::Pkey::from_expanded_private(alg, sk.expose()).map_err(e)?;
                ensure(ok.decapsulate(&ct).map_err(e)?.ct_eq(&ss), "mismatch")?;
                ensure(
                    ok.export_pub().map_err(e)? == pk,
                    "public key derived by OpenSSL differs",
                )?;
                Ok(
                    "liboqs dk imported by OpenSSL; decaps agrees; ek re-derived identically"
                        .into(),
                )
            },
        );
        r.run(
            "kem.interop.ossl-sk-into-oqs",
            Category::Interop,
            "both",
            alg,
            || {
                let ok = ossl::Pkey::generate(alg).map_err(e)?;
                let (ct, ss) = ok.encapsulate(None).map_err(e)?;
                let q = oqs::Kem::new(alg).map_err(e)?;
                ensure(
                    q.decaps(&ct, ok.export_priv().map_err(e)?.expose())
                        .map_err(e)?
                        .ct_eq(&ss),
                    "mismatch",
                )?;
                Ok("OpenSSL dk exported; liboqs decaps agrees".into())
            },
        );

        // ---- Negative / implicit rejection
        r.run(
            "kem.neg.wrong-length-ct",
            Category::Negative,
            "openssl",
            alg,
            || {
                let k = ossl::Pkey::generate(alg).map_err(e)?;
                let (ct, _) = k.encapsulate(None).map_err(e)?;
                ensure(
                    k.decapsulate(&ct[..ct.len() - 1]).is_err(),
                    "short ct accepted",
                )?;
                let mut long = ct.clone();
                long.push(0);
                ensure(k.decapsulate(&long).is_err(), "long ct accepted")?;
                ensure(k.decapsulate(&[]).is_err(), "empty ct accepted")?;
                Ok("short/long/empty ciphertext rejected with error".into())
            },
        );
        r.run("kem.neg.wrong-length-ct", Category::Negative, "liboqs", alg, || {
            let k = oqs::Kem::new(alg).map_err(e)?;
            let (pk, sk) = k.keypair().map_err(e)?;
            let (ct, _) = k.encaps(&pk).map_err(e)?;
            for bad in [&ct[..ct.len() - 1], &[][..]] {
                match k.decaps(bad, sk.expose()) {
                    Err(x) if x.kind == Kind::InvalidInputLength => {}
                    _ => return Err("wrapper did not reject bad length".into()),
                }
            }
            Ok("wrapper rejects bad lengths pre-FFI (library itself performs no length checks)".into())
        });
        r.run("kem.neg.implicit-rejection", Category::Negative, "openssl", alg, || {
            let k = ossl::Pkey::generate(alg).map_err(e)?;
            let (ct, ss) = k.encapsulate(None).map_err(e)?;
            let bad = flip(&ct, 7);
            let a = k.decapsulate(&bad).map_err(|x| format!("expected implicit rejection (Ok), got error: {x}"))?;
            let b = k.decapsulate(&bad).map_err(e)?;
            ensure(!a.ct_eq(&ss), "tampered ct produced the genuine secret")?;
            ensure(a.ct_eq(&b), "implicit-rejection output not deterministic")?;
            Ok("tampered ct -> Ok(pseudorandom K'), K' != K, K' deterministic (FIPS 203 implicit rejection)".into())
        });
        r.run(
            "kem.neg.implicit-rejection",
            Category::Negative,
            "liboqs",
            alg,
            || {
                let k = oqs::Kem::new(alg).map_err(e)?;
                let (pk, sk) = k.keypair().map_err(e)?;
                let (ct, ss) = k.encaps(&pk).map_err(e)?;
                let bad = flip(&ct, 7);
                let a = k
                    .decaps(&bad, sk.expose())
                    .map_err(|x| format!("expected implicit rejection (Ok), got error: {x}"))?;
                let b = k.decaps(&bad, sk.expose()).map_err(e)?;
                ensure(
                    !a.ct_eq(&ss) && a.ct_eq(&b),
                    "implicit rejection semantics violated",
                )?;
                Ok("same semantics as OpenSSL".into())
            },
        );
        r.run(
            "kem.neg.public-key-import",
            Category::Negative,
            "openssl",
            alg,
            || {
                let k = ossl::Pkey::generate(alg).map_err(e)?;
                let pk = k.export_pub().map_err(e)?;
                ensure(
                    ossl::Pkey::from_public(alg, &pk[..pk.len() - 1]).is_err(),
                    "short pk accepted",
                )?;
                ensure(
                    ossl::Pkey::from_public(alg, &[]).is_err(),
                    "empty pk accepted",
                )?;
                let pub_only = ossl::Pkey::from_public(alg, &pk).map_err(e)?;
                ensure(
                    pub_only.decapsulate(&vec![0u8; 800]).is_err(),
                    "public-only key performed decapsulation",
                )?;
                Ok("short/empty pk rejected; public-only key cannot decapsulate".into())
            },
        );
        // FIPS 203 §7.2 encapsulation-key modulus check: coefficient >= q must be rejected.
        r.run(
            "kem.obs.nonreduced-ek",
            Category::Observation,
            "openssl",
            alg,
            || {
                let k = ossl::Pkey::generate(alg).map_err(e)?;
                let mut pk = k.export_pub().map_err(e)?;
                pk[0] = 0xFF;
                pk[1] = 0xFF; // 12-bit coefficient 0xFFF = 4095 >= q (3329)
                Ok(match ossl::Pkey::from_public(alg, &pk) {
                    Err(x) => format!(
                        "import REJECTED ({})",
                        x.detail.chars().take(80).collect::<String>()
                    ),
                    Ok(p) => format!(
                        "import ACCEPTED; encapsulate -> {}",
                        if p.encapsulate(None).is_ok() {
                            "Ok"
                        } else {
                            "Err"
                        }
                    ),
                })
            },
        );
        r.run("kem.obs.nonreduced-ek", Category::Observation, "liboqs", alg, || {
            let k = oqs::Kem::new(alg).map_err(e)?;
            let (mut pk, _) = k.keypair().map_err(e)?;
            pk[0] = 0xFF;
            pk[1] = 0xFF;
            Ok(match k.encaps(&pk) {
                Err(x) => format!("encaps REJECTED ({x})"),
                Ok(_) => "encaps ACCEPTED a non-reduced encapsulation key (no FIPS 203 §7.2 modulus check observed)".into(),
            })
        });
    }
    r.run(
        "kem.neg.unsupported-algorithm",
        Category::Negative,
        "openssl",
        "ML-KEM-999",
        || {
            ensure(
                !ossl::pkey_alg_available("ML-KEM-999"),
                "bogus alg available",
            )?;
            ensure(
                ossl::Pkey::generate("ML-KEM-999").map_err(|x| x.kind).err()
                    == Some(Kind::UnsupportedAlgorithm),
                "wrong error kind",
            )?;
            Ok("UnsupportedAlgorithm, no silent substitution".into())
        },
    );
    r.run(
        "kem.neg.unsupported-algorithm",
        Category::Negative,
        "liboqs",
        "ML-KEM-999",
        || {
            ensure(
                oqs::Kem::new("ML-KEM-999").err().map(|x| x.kind)
                    == Some(Kind::UnsupportedAlgorithm),
                "wrong error kind",
            )?;
            Ok("UnsupportedAlgorithm".into())
        },
    );
}

// ---------------------------------------------------------------------------------------------
fn sigs(r: &mut Report, recs: &[Rec]) {
    let msg = b"NoKitty controlled test message -- not a secret";
    // SLH-DSA 's' variants sign in seconds; self tests use the fast 'f' variants.
    let self_algs: Vec<&str> = DSAS
        .iter()
        .copied()
        .chain(["SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"])
        .collect();
    for alg in self_algs {
        let id = if alg.starts_with("ML") {
            "dsa.self"
        } else {
            "slh.self"
        };
        r.run(id, Category::SelfConsistency, "openssl", alg, || {
            let k = ossl::Pkey::generate(alg).map_err(e)?;
            let sig = k.sign(msg, None, false).map_err(e)?;
            ensure(
                k.verify(msg, &sig, None).map_err(e)?,
                "valid signature rejected",
            )?;
            Ok(format!(
                "pk={} sk={} sig={}",
                k.export_pub().map_err(e)?.len(),
                k.export_priv().map_err(e)?.len(),
                sig.len()
            ))
        });
        r.run(&format!("{id}.neg.tamper"), Category::Negative, "openssl", alg, || {
            let k = ossl::Pkey::generate(alg).map_err(e)?;
            let sig = k.sign(msg, None, false).map_err(e)?;
            ensure(!k.verify(b"NoKitty controlled test message -- not a secreT", &sig, None).map_err(e)?, "modified message verified")?;
            ensure(!k.verify(msg, &flip(&sig, 3), None).map_err(e)?, "modified signature (head) verified")?;
            ensure(!k.verify(msg, &flip(&sig, sig.len() - 1), None).map_err(e)?, "modified signature (tail) verified")?;
            ensure(!k.verify(msg, &sig[..sig.len() - 1], None).unwrap_or(false), "truncated signature verified")?;
            let mut ext = sig.clone();
            ext.push(0);
            ensure(!k.verify(msg, &ext, None).unwrap_or(false), "extended signature verified")?;
            ensure(!k.verify(msg, &[], None).unwrap_or(false), "empty signature verified")?;
            let other = ossl::Pkey::generate(alg).map_err(e)?;
            ensure(!other.verify(msg, &sig, None).map_err(e)?, "verified under wrong key")?;
            ensure(k.verify(b"", &k.sign(b"", None, false).map_err(e)?, None).map_err(e)?, "empty message roundtrip failed")?;
            let s = k.sign(msg, Some(b"ctx-A"), false).map_err(e)?;
            ensure(k.verify(msg, &s, Some(b"ctx-A")).map_err(e)?, "context roundtrip failed")?;
            ensure(!k.verify(msg, &s, Some(b"ctx-B")).map_err(e)?, "wrong context verified")?;
            ensure(!k.verify(msg, &s, None).map_err(e)?, "context-signed sig verified with empty context")?;
            ensure(k.sign(msg, Some(&[0u8; 256]), false).is_err(), "256-byte context accepted")?;
            Ok("tampered msg/sig(head,tail,trunc,ext,empty)/wrong key/wrong ctx all rejected; empty msg ok; 256B ctx rejected".into())
        });
        if let Some(on) = oqs_sig_name(alg) {
            r.run(id, Category::SelfConsistency, "liboqs", alg, || {
                let s = oqs::Sig::new(&on).map_err(e)?;
                let (pk, sk) = s.keypair().map_err(e)?;
                let sig = s.sign(msg, None, sk.expose()).map_err(e)?;
                ensure(s.verify(msg, &sig, None, &pk).map_err(e)?, "valid signature rejected")?;
                let i = s.info();
                Ok(format!("liboqs id={} pk={} sk={} sig(max)={} sig(actual)={} nist_level={} euf_cma={} suf_cma={} ctx={}", i.name, i.pk, i.sk, i.sig, sig.len(), i.nist_level, i.euf_cma, i.suf_cma, i.ctx_support))
            });
            r.run(&format!("{id}.neg.tamper"), Category::Negative, "liboqs", alg, || {
                let s = oqs::Sig::new(&on).map_err(e)?;
                let (pk, sk) = s.keypair().map_err(e)?;
                let sig = s.sign(msg, None, sk.expose()).map_err(e)?;
                ensure(!s.verify(b"NoKitty controlled test message -- not a secreT", &sig, None, &pk).map_err(e)?, "modified message verified")?;
                ensure(!s.verify(msg, &flip(&sig, 3), None, &pk).map_err(e)?, "modified signature verified")?;
                ensure(s.verify(msg, &sig[..sig.len() - 1], None, &pk).err().map(|x| x.kind) == Some(Kind::InvalidInputLength), "truncated signature not rejected by wrapper")?;
                ensure(s.verify(msg, &[], None, &pk).err().map(|x| x.kind) == Some(Kind::InvalidInputLength), "empty signature not rejected by wrapper")?;
                ensure(s.verify(msg, &sig, None, &pk[..pk.len() - 1]).is_err(), "wrapper accepted short pk")?;
                ensure(s.sign(msg, None, &sk.expose()[..10]).is_err(), "wrapper accepted short sk")?;
                if s.info().ctx_support {
                    let c = s.sign(msg, Some(b"ctx-A"), sk.expose()).map_err(e)?;
                    ensure(s.verify(msg, &c, Some(b"ctx-A"), &pk).map_err(e)?, "ctx roundtrip failed")?;
                    ensure(!s.verify(msg, &c, Some(b"ctx-B"), &pk).map_err(e)?, "wrong ctx verified")?;
                }
                Ok("tampered sig rejected by liboqs; truncated/empty sig rejected by WRAPPER (liboqs SLH-DSA verify ignores sig_len and can crash; see findings F1); key lengths enforced".into())
            });
        } else {
            r.skip(
                id,
                Category::SelfConsistency,
                "liboqs",
                alg,
                "no liboqs identifier",
            );
        }
    }

    // ---- KAT: keygen (ML-DSA + all SLH-DSA)
    for v in vectors::of_kind(recs, "sig-keygen") {
        let alg = v.alg.as_str();
        r.run(
            "sig.kat.keygen(ACVP)",
            Category::KnownAnswer,
            "openssl",
            alg,
            || {
                let k = ossl::Pkey::generate_from_seed(alg, v.get("seed")).map_err(e)?;
                ensure(k.export_pub().map_err(e)? == v.get("pub"), "pk mismatch")?;
                ensure(
                    k.export_priv().map_err(e)?.expose() == v.get("priv"),
                    "sk mismatch",
                )?;
                Ok("seed -> pk,sk match ACVP".into())
            },
        );
    }
    // ---- KAT: ML-DSA deterministic siggen with context; liboqs verifies the independent signature
    for v in vectors::of_kind(recs, "sig-siggen") {
        let alg = v.alg.as_str();
        r.run(
            "dsa.kat.siggen(ACVP)",
            Category::KnownAnswer,
            "openssl",
            alg,
            || {
                let k = ossl::Pkey::from_expanded_private(alg, v.get("privraw")).map_err(e)?;
                let sig = k.sign(v.get("msg"), Some(v.get("ctx")), true).map_err(e)?;
                ensure(
                    sig == v.get("sig"),
                    "deterministic signature differs from ACVP",
                )?;
                ensure(
                    k.verify(v.get("msg"), v.get("sig"), Some(v.get("ctx")))
                        .map_err(e)?,
                    "ACVP signature did not verify",
                )?;
                Ok("deterministic sign(ctx) reproduces ACVP signature; verifies".into())
            },
        );
        match oqs_sig_name(alg) {
            Some(on) => r.run("dsa.kat.sigver(ACVP-siggen)", Category::KnownAnswer, "liboqs", alg, || {
                let k = ossl::Pkey::from_expanded_private(alg, v.get("privraw")).map_err(e)?;
                let pk = k.export_pub().map_err(e)?;
                let s = oqs::Sig::new(&on).map_err(e)?;
                ensure(s.verify(v.get("msg"), v.get("sig"), Some(v.get("ctx")), &pk).map_err(e)?, "liboqs rejected independent ACVP signature")?;
                ensure(!s.verify(v.get("msg"), &flip(v.get("sig"), 5), Some(v.get("ctx")), &pk).map_err(e)?, "liboqs accepted tampered ACVP signature")?;
                // And the other direction: liboqs signs with the ACVP expanded sk, OpenSSL verifies.
                let sig2 = s.sign(v.get("msg"), Some(v.get("ctx")), v.get("privraw")).map_err(e)?;
                ensure(k.verify(v.get("msg"), &sig2, Some(v.get("ctx"))).map_err(e)?, "OpenSSL rejected liboqs signature made with ACVP sk")?;
                Ok("liboqs verifies ACVP signature (pk re-derived by OpenSSL from expanded sk); tampered rejected; liboqs sig under ACVP sk verifies in OpenSSL".into())
            }),
            None => r.skip("dsa.kat.sigver(ACVP-siggen)", Category::KnownAnswer, "liboqs", alg, "not enabled"),
        }
    }

    // ---- Interop (pure mode, empty or explicit ctx)
    let interop_algs: Vec<&str> = DSAS
        .iter()
        .copied()
        .chain(["SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"])
        .collect();
    for alg in interop_algs {
        let Some(on) = oqs_sig_name(alg) else {
            continue;
        };
        r.run(
            "sig.interop.ossl-sign/oqs-verify",
            Category::Interop,
            "both",
            alg,
            || {
                let k = ossl::Pkey::generate(alg).map_err(e)?;
                let s = oqs::Sig::new(&on).map_err(e)?;
                let pk = k.export_pub().map_err(e)?;
                let sig = k.sign(msg, None, false).map_err(e)?;
                ensure(
                    s.verify(msg, &sig, None, &pk).map_err(e)?,
                    "liboqs rejected OpenSSL signature",
                )?;
                let sc = k.sign(msg, Some(b"nk-ctx"), false).map_err(e)?;
                ensure(
                    s.verify(msg, &sc, Some(b"nk-ctx"), &pk).map_err(e)?,
                    "liboqs rejected OpenSSL ctx signature",
                )?;
                Ok("OpenSSL signature (empty + explicit ctx) verified by liboqs".into())
            },
        );
        r.run("sig.interop.oqs-sign/ossl-verify", Category::Interop, "both", alg, || {
            let s = oqs::Sig::new(&on).map_err(e)?;
            let (pk, sk) = s.keypair().map_err(e)?;
            let kp = ossl::Pkey::from_public(alg, &pk).map_err(e)?;
            let sig = s.sign(msg, None, sk.expose()).map_err(e)?;
            ensure(kp.verify(msg, &sig, None).map_err(e)?, "OpenSSL rejected liboqs signature")?;
            let sc = s.sign(msg, Some(b"nk-ctx"), sk.expose()).map_err(e)?;
            ensure(kp.verify(msg, &sc, Some(b"nk-ctx"), ).map_err(e)?, "OpenSSL rejected liboqs ctx signature")?;
            Ok("liboqs signature (empty + explicit ctx) verified by OpenSSL via raw public key import".into())
        });
        r.run("sig.interop.sk-roundtrip", Category::Interop, "both", alg, || {
            let s = oqs::Sig::new(&on).map_err(e)?;
            let (pk, sk) = s.keypair().map_err(e)?;
            let k = ossl::Pkey::from_expanded_private(alg, sk.expose()).map_err(e)?;
            ensure(k.export_pub().map_err(e)? == pk, "pk derived by OpenSSL from liboqs sk differs")?;
            let sig = k.sign(msg, None, false).map_err(e)?;
            ensure(s.verify(msg, &sig, None, &pk).map_err(e)?, "liboqs rejected signature from imported sk")?;
            Ok("liboqs expanded sk imported into OpenSSL; derived pk identical; signature verifies in liboqs".into())
        });
    }

    // ---- Observations: raw representation sizes (informational)
    r.run(
        "sig.obs.encodings",
        Category::Observation,
        "openssl",
        "ML-DSA-65",
        || {
            let k = ossl::Pkey::generate("ML-DSA-65").map_err(e)?;
            let seed = k
                .export_seed()
                .map(|s| s.len().to_string())
                .unwrap_or_else(|x| format!("unavailable ({})", x.kind as u8));
            Ok(format!(
                "pub={} expanded-priv={} seed-len={} (seed retained after generate)",
                k.export_pub().map_err(e)?.len(),
                k.export_priv().map_err(e)?.len(),
                seed
            ))
        },
    );
    r.run(
        "sig.obs.imported-seed-retained",
        Category::Observation,
        "openssl",
        "ML-DSA-65",
        || {
            let k = ossl::Pkey::generate("ML-DSA-65").map_err(e)?;
            let kk = ossl::Pkey::from_expanded_private(
                "ML-DSA-65",
                k.export_priv().map_err(e)?.expose(),
            )
            .map_err(e)?;
            Ok(format!(
                "key imported from expanded priv: seed export {}",
                if kk.export_seed().is_ok() {
                    "AVAILABLE"
                } else {
                    "UNAVAILABLE (expanded form carries no seed)"
                }
            ))
        },
    );
}

// ---------------------------------------------------------------------------------------------
fn classical(r: &mut Report, recs: &[Rec]) {
    use openssl::hash::{hash, MessageDigest};
    use openssl::pkey::{Id, PKey};
    use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};

    for v in vectors::of_kind(recs, "hash") {
        r.run("hash.kat", Category::KnownAnswer, "openssl", &v.alg, || {
            let md = match v.alg.as_str() {
                "SHA256" => MessageDigest::sha256(),
                "SHA384" => MessageDigest::sha384(),
                "SHA512" => MessageDigest::sha512(),
                "SHA3-256" => MessageDigest::sha3_256(),
                "SHA3-512" => MessageDigest::sha3_512(),
                x => return Err(format!("unmapped {x}")),
            };
            ensure(
                &*hash(md, v.get("msg")).map_err(e)? == v.get("out"),
                "digest mismatch",
            )?;
            Ok("matches vector".into())
        });
    }
    for v in vectors::of_kind(recs, "xof") {
        r.run("xof.kat", Category::KnownAnswer, "openssl", &v.alg, || {
            let name = if v.alg == "SHAKE128" {
                "SHAKE-128"
            } else {
                "SHAKE-256"
            };
            let out = ossl::xof(name, v.get("msg"), v.get("out").len()).map_err(e)?;
            ensure(out == v.get("out"), "xof mismatch")?;
            let short = ossl::xof(name, v.get("msg"), 17).map_err(e)?;
            ensure(
                short[..] == v.get("out")[..17],
                "XOF prefix property violated",
            )?;
            Ok(format!(
                "{} output bytes match; shorter output is a prefix",
                out.len()
            ))
        });
    }
    for v in vectors::of_kind(recs, "hkdf") {
        r.run(
            "hkdf.kat(RFC5869 A.1)",
            Category::KnownAnswer,
            "openssl",
            "HKDF-SHA256",
            || {
                use openssl::md::Md;
                use openssl::pkey_ctx::PkeyCtx;
                let mut c = PkeyCtx::new_id(Id::HKDF).map_err(e)?;
                c.derive_init().map_err(e)?;
                c.set_hkdf_md(Md::sha256()).map_err(e)?;
                c.set_hkdf_key(v.get("ikm")).map_err(e)?;
                c.set_hkdf_salt(v.get("salt")).map_err(e)?;
                c.add_hkdf_info(v.get("info")).map_err(e)?;
                let mut out = vec![0u8; v.get("okm").len()];
                c.derive(Some(&mut out)).map_err(e)?;
                ensure(out == v.get("okm"), "OKM mismatch")?;
                Ok("OKM matches RFC 5869 A.1".into())
            },
        );
    }
    for v in vectors::of_kind(recs, "aead") {
        let (key, iv, aad, pt, ct, tag) = (
            v.get("key"),
            v.get("iv"),
            v.get("aad"),
            v.get("pt"),
            v.get("ct"),
            v.get("tag"),
        );
        r.run(
            "aead.kat(GCM spec TC16)",
            Category::KnownAnswer,
            "openssl",
            "AES-256-GCM",
            || {
                let mut t = [0u8; 16];
                let c = encrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), aad, pt, &mut t)
                    .map_err(e)?;
                ensure(c == ct && t == tag, "ciphertext/tag mismatch")?;
                ensure(
                    decrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), aad, ct, tag).map_err(e)?
                        == pt,
                    "decrypt mismatch",
                )?;
                Ok("ct,tag match; decrypt recovers plaintext".into())
            },
        );
        r.run("aead.obs.truncated-tag", Category::Observation, "openssl", "AES-256-GCM", || {
            let r15 = decrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), aad, ct, &tag[..15]).is_ok();
            let r12 = decrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), aad, ct, &tag[..12]).is_ok();
            let r1 = decrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), aad, ct, &tag[..1]).is_ok();
            Ok(format!("truncated-tag decrypt accepted? 15B={r15} 12B={r12} 1B={r1} (a NoKitty AEAD contract must pin the tag length to 16 bytes)"))
        });
        r.run("aead.neg", Category::Negative, "openssl", "AES-256-GCM", || {
            let d = |key: &[u8], iv: &[u8], aad: &[u8], ct: &[u8], tag: &[u8]| decrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), aad, ct, tag);
            ensure(d(key, iv, aad, ct, tag).is_ok(), "baseline decrypt failed")?;
            ensure(d(key, iv, aad, &flip(ct, 4), tag).is_err(), "modified ciphertext authenticated")?;
            ensure(d(key, iv, aad, ct, &flip(tag, 0)).is_err(), "modified tag authenticated")?;
            ensure(d(key, iv, &flip(aad, 0), ct, tag).is_err(), "modified AAD authenticated")?;
            ensure(d(key, iv, &[], ct, tag).is_err(), "missing AAD authenticated")?;
            ensure(d(&flip(key, 0), iv, aad, ct, tag).is_err(), "wrong key authenticated")?;
            ensure(d(key, &flip(iv, 0), aad, ct, tag).is_err(), "wrong IV authenticated")?;
            ensure(d(key, iv, aad, &ct[..ct.len() - 1], tag).is_err(), "truncated ct authenticated")?;
            ensure(d(&key[..31], iv, aad, ct, tag).is_err(), "31-byte key accepted")?;
            let mut t = [0u8; 16];
            let e1 = encrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), aad, &[], &mut t).map_err(e)?;
            ensure(e1.is_empty() && d(key, iv, aad, &[], &t).is_ok(), "empty plaintext roundtrip failed")?;
            Ok("modified ct/tag/AAD/key/IV, truncated ct, short key all fail authentication; empty plaintext ok".into())
        });
    }
    for v in vectors::of_kind(recs, "x25519") {
        r.run(
            "x25519.kat(RFC7748 6.1)",
            Category::KnownAnswer,
            "openssl",
            "X25519",
            || {
                let a =
                    PKey::private_key_from_raw_bytes(v.get("alice_priv"), Id::X25519).map_err(e)?;
                let b = PKey::public_key_from_raw_bytes(v.get("bob_pub"), Id::X25519).map_err(e)?;
                let mut d = openssl::derive::Deriver::new(&a).map_err(e)?;
                d.set_peer(&b).map_err(e)?;
                ensure(
                    d.derive_to_vec().map_err(e)? == v.get("shared"),
                    "shared secret mismatch",
                )?;
                Ok("shared secret matches RFC 7748".into())
            },
        );
        r.run(
            "x25519.neg.low-order-point",
            Category::Negative,
            "openssl",
            "X25519",
            || {
                let a =
                    PKey::private_key_from_raw_bytes(v.get("alice_priv"), Id::X25519).map_err(e)?;
                let zero = PKey::public_key_from_raw_bytes(&[0u8; 32], Id::X25519).map_err(e)?;
                let mut d = openssl::derive::Deriver::new(&a).map_err(e)?;
                d.set_peer(&zero).map_err(e)?;
                match d.derive_to_vec() {
                    Err(_) => Ok("all-zero (low-order) peer key REJECTED at derive".into()),
                    Ok(_) => Err(
                        "all-zero shared secret returned for low-order peer key; caller must check"
                            .into(),
                    ),
                }
            },
        );
    }
    for v in vectors::of_kind(recs, "ed25519") {
        r.run(
            "ed25519.kat(RFC8032 7.1 T1)",
            Category::KnownAnswer,
            "openssl",
            "Ed25519",
            || {
                use openssl::sign::{Signer, Verifier};
                let sk = PKey::private_key_from_raw_bytes(v.get("priv"), Id::ED25519).map_err(e)?;
                ensure(
                    sk.raw_public_key().map_err(e)? == v.get("pub"),
                    "derived pk mismatch",
                )?;
                let sig = Signer::new_without_digest(&sk)
                    .map_err(e)?
                    .sign_oneshot_to_vec(v.get("msg"))
                    .map_err(e)?;
                ensure(
                    sig == v.get("sig"),
                    "signature mismatch (Ed25519 is deterministic)",
                )?;
                let pk = PKey::public_key_from_raw_bytes(v.get("pub"), Id::ED25519).map_err(e)?;
                let ok = Verifier::new_without_digest(&pk)
                    .map_err(e)?
                    .verify_oneshot(&sig, v.get("msg"))
                    .map_err(e)?;
                ensure(ok, "own signature rejected")?;
                ensure(
                    !Verifier::new_without_digest(&pk)
                        .map_err(e)?
                        .verify_oneshot(&flip(&sig, 9), v.get("msg"))
                        .unwrap_or(false),
                    "tampered sig verified",
                )?;
                ensure(
                    !Verifier::new_without_digest(&pk)
                        .map_err(e)?
                        .verify_oneshot(&sig, b"x")
                        .unwrap_or(false),
                    "tampered msg verified",
                )?;
                Ok("sig matches RFC 8032; tampered sig/msg rejected".into())
            },
        );
    }
    // Randomness observation: two independent generations must differ.
    r.run(
        "rand.keygen-distinct",
        Category::SelfConsistency,
        "openssl",
        "ML-KEM-768",
        || {
            let a = ossl::Pkey::generate("ML-KEM-768")
                .map_err(e)?
                .export_pub()
                .map_err(e)?;
            let b = ossl::Pkey::generate("ML-KEM-768")
                .map_err(e)?
                .export_pub()
                .map_err(e)?;
            ensure(a != b, "identical keys from two generations")?;
            Ok("two fresh keygens differ (sanity only; NOT a randomness quality test)".into())
        },
    );
    r.run(
        "rand.keygen-distinct",
        Category::SelfConsistency,
        "liboqs",
        "ML-KEM-768",
        || {
            let k = oqs::Kem::new("ML-KEM-768").map_err(e)?;
            let a = k.keypair().map_err(e)?.0;
            let b = k.keypair().map_err(e)?.0;
            ensure(a != b, "identical keys from two generations")?;
            Ok("two fresh keygens differ (sanity only; NOT a randomness quality test)".into())
        },
    );
    let _: Option<Secret> = None;
    let _ = hex::encode(&[]);
}

fn lifecycle(r: &mut Report) {
    r.run("lifecycle.repeat-init-free", Category::Negative, "both", "-", || {
        for _ in 0..200 {
            ossl::init();
            oqs::init();
            let k = oqs::Kem::new("ML-KEM-768").map_err(e)?;
            let (pk, sk) = k.keypair().map_err(e)?;
            let (ct, ss) = k.encaps(&pk).map_err(e)?;
            ensure(k.decaps(&ct, sk.expose()).map_err(e)?.ct_eq(&ss), "mismatch")?;
            let p = ossl::Pkey::generate("ML-KEM-768").map_err(e)?;
            drop(p);
        }
        Ok("200x repeated init + create/use/free of both providers without error (leak check: see PROVIDER_VERIFICATION.md valgrind run)".into())
    });
    r.run(
        "lifecycle.error-queue-clean",
        Category::Negative,
        "openssl",
        "-",
        || {
            let _ = ossl::Pkey::generate("NOPE");
            // A subsequent successful operation must not be poisoned by the earlier failure.
            ossl::Pkey::generate("ML-KEM-512").map_err(e)?;
            Ok("failed lookup does not poison later operations (queue drained)".into())
        },
    );
}

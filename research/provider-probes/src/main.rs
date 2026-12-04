//! `provider-probe` -- development/research utility. Subcommands:
//!   capabilities   print runtime capability report (versions, algorithms)
//!   probe          run the full verification suite; exit 1 on any FAIL
//!   bench          preliminary timing/size baseline (NOT a product benchmark)
use nokitty_provider_probes::{oqs, ossl, probes};
use std::process::ExitCode;

fn main() -> ExitCode {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "probe".into());
    ossl::init();
    oqs::init();
    match cmd.as_str() {
        "capabilities" => {
            println!(
                "openssl: {} (0x{:x})",
                ossl::version_text(),
                ossl::version_num()
            );
            println!("liboqs : {}", oqs::version());
            println!("liboqs KEM algorithms compiled in:");
            for a in oqs::kem_algs() {
                println!("  {a} enabled={}", oqs::kem_enabled(&a));
            }
            println!("liboqs SIG algorithms compiled in:");
            for a in oqs::sig_algs() {
                println!("  {a} enabled={}", oqs::sig_enabled(&a));
            }
            ExitCode::SUCCESS
        }
        "probe" => {
            let rep = probes::run_all();
            for o in &rep.outcomes {
                println!("{o}");
            }
            let c = |s: probes::Status| rep.outcomes.iter().filter(|o| o.status == s).count();
            println!(
                "\nTOTAL {}  PASS {}  FAIL {}  OBSERVED {}  SKIPPED {}",
                rep.outcomes.len(),
                c(probes::Status::Pass),
                c(probes::Status::Fail),
                c(probes::Status::Observed),
                c(probes::Status::Skipped)
            );
            if rep.failures().is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "raw-short-sig" => {
            // Child-process experiment: see tools/short_sig_experiment.sh
            let alg = std::env::args().nth(2).expect("alg");
            let n = probes::oqs_sig_name(&alg).unwrap_or(alg.clone());
            let sig = oqs::Sig::new(&n).expect("alg enabled");
            let (pk, sk) = sig.keypair().expect("keypair");
            let m = b"experiment";
            let good = sig.sign(m, None, sk.expose()).expect("sign");
            let cut = std::env::args()
                .nth(3)
                .map(|x| x.parse::<usize>().unwrap())
                .unwrap_or(1);
            // SAFETY: deliberate, documented precondition violation inside an expendable child process.
            // cut >= signature length => pass the canonical empty slice (dangling, non-readable pointer, len 0).
            let short: &[u8] = if cut >= good.len() {
                &[]
            } else {
                &good[..good.len() - cut]
            };
            // SAFETY: deliberate, documented precondition violation inside an expendable child process.
            let r = unsafe { oqs::verify_unchecked_experiment(&sig, m, short, &pk) };
            println!(
                "{alg}: unchecked verify of signature shortened by {cut} byte(s) returned {r}"
            );
            ExitCode::SUCCESS
        }
        "kyber-vs-mlkem" => {
            // Needs a liboqs built with OQS_ALGS_ENABLED=All (Kyber enabled). Demonstrates that research-name
            // identifiers are NOT interchangeable with the finalized standard although sizes are identical.
            for (kyber, mlkem) in [
                ("Kyber512", "ML-KEM-512"),
                ("Kyber768", "ML-KEM-768"),
                ("Kyber1024", "ML-KEM-1024"),
            ] {
                match (oqs::Kem::new(kyber), oqs::Kem::new(mlkem)) {
                    (Ok(k), Ok(m)) => {
                        let (ki, mi) = (k.info(), m.info());
                        let same_sizes =
                            (ki.pk, ki.sk, ki.ct, ki.ss) == (mi.pk, mi.sk, mi.ct, mi.ss);
                        let (kpk, ksk) = k.keypair().expect("kyber keypair");
                        let (ct, ss) = m.encaps(&kpk).expect("mlkem encaps");
                        let a_ok = k
                            .decaps(&ct, ksk.expose())
                            .expect("kyber decaps")
                            .ct_eq(&ss);
                        let (mpk, msk) = m.keypair().expect("mlkem keypair");
                        let (ct2, ss2) = k.encaps(&mpk).expect("kyber encaps");
                        let b_ok = m
                            .decaps(&ct2, msk.expose())
                            .expect("mlkem decaps")
                            .ct_eq(&ss2);
                        println!("{kyber} vs {mlkem}: identical sizes={same_sizes}; keypair_seed_len(kyber)={}; Kyber-key/ML-KEM-encaps/Kyber-decaps agree={a_ok}; ML-KEM-key/Kyber-encaps/ML-KEM-decaps agree={b_ok}", ki.keypair_seed);
                    }
                    _ => println!("{kyber}: not enabled in this liboqs build (STD) -- expected"),
                }
            }
            ExitCode::SUCCESS
        }
        "bench" => {
            nokitty_provider_probes::bench::run();
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: provider-probe [capabilities|probe|bench]");
            ExitCode::from(2)
        }
    }
}

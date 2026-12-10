//! Cross-check against NK-MATH's independently generated probability fixtures (NK-AMATH-016,
//! `ADVANCED_MATH_ASSURANCE.md` §1.3). NK-MATH (draft PR #17) is not merged into this branch, so its
//! fixtures are read from a directory given on the command line:
//!
//! ```text
//! git fetch origin claude/ecstatic-hamilton-m7veap
//! mkdir -p /tmp/nkmath && for f in max_invocations collision_bounds birthday_exact; do
//!   git show 4d427d3ee4b9:reference-models/nokitty-mathref/fixtures/$f.txt > /tmp/nkmath/$f.txt; done
//! cargo run --locked -q -p nokitty-amath --example nkmath_crosscheck -- /tmp/nkmath
//! ```
//!
//! Every row must agree exactly (rational equality). Exit status: 0 all rows agree, 1 a row disagrees
//! or cannot be parsed, 2 usage or I/O error. Once PR #17 is merged this becomes a test (owner action
//! OA-3).

use nokitty_amath::collision::{
    CollisionError, DEFAULT_EXACT_LIMIT_BITS, exact, max_samples_within, union_bound,
};
use nokitty_amath::nat::Nat;
use nokitty_amath::ratio::Ratio;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

/// Data rows of a fixture file (comments and blank lines dropped).
fn rows(dir: &Path, name: &str) -> Result<Vec<String>, String> {
    let path = dir.join(format!("{name}.txt"));
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(str::to_owned)
        .collect())
}

fn nat(field: &str) -> Result<Nat, String> {
    field.parse().map_err(|_| format!("not a natural: {field}"))
}

fn small(field: &str) -> Result<usize, String> {
    field
        .parse()
        .map_err(|_| format!("not a small natural: {field}"))
}

fn fraction(field: &str) -> Result<Ratio, String> {
    let (n, d) = field
        .split_once('/')
        .ok_or_else(|| format!("not a fraction: {field}"))?;
    Ratio::new(nat(n)?, nat(d)?).ok_or_else(|| format!("zero denominator: {field}"))
}

fn arithmetic(e: CollisionError) -> String {
    format!("arithmetic error: {e:?}")
}

/// One fixture row: `Ok(true)` agrees, `Ok(false)` disagrees.
fn check(file: &str, fields: &[&str]) -> Result<bool, String> {
    match (file, fields) {
        // nonce_bits target_exp max_q
        ("max_invocations", [bits, exp, q]) => {
            let exp = i32::try_from(small(exp)?).map_err(|_| "exponent too large".to_owned())?;
            let got = max_samples_within(&Nat::pow2(small(bits)?), &Ratio::pow2(-exp))
                .map_err(arithmetic)?;
            Ok(got == nat(q)?)
        }
        // name q nonce_bits num/den
        ("collision_bounds", [_, q, bits, bound]) => {
            let got = union_bound(&nat(q)?, &Nat::pow2(small(bits)?)).map_err(arithmetic)?;
            Ok(got == fraction(bound)?)
        }
        // space samples num/den
        ("birthday_exact", [space, samples, p]) => {
            let samples: u64 = samples
                .parse()
                .map_err(|_| format!("not a u64: {samples}"))?;
            let got = exact(samples, &nat(space)?, DEFAULT_EXACT_LIMIT_BITS).map_err(arithmetic)?;
            Ok(got == fraction(p)?)
        }
        _ => Err(format!("unexpected row shape in {file}: {fields:?}")),
    }
}

fn run(dir: &Path, out: &mut impl std::io::Write) -> Result<bool, String> {
    let mut all_agree = true;
    for file in ["max_invocations", "collision_bounds", "birthday_exact"] {
        let rows = rows(dir, file)?;
        let mut agreed = 0usize;
        for row in &rows {
            let fields: Vec<&str> = row.split_whitespace().collect();
            match check(file, &fields) {
                Ok(true) => agreed += 1,
                Ok(false) => {
                    all_agree = false;
                    writeln!(out, "DISAGREE {file}: {row}").map_err(|e| e.to_string())?;
                }
                Err(e) => {
                    all_agree = false;
                    writeln!(out, "ERROR {file}: {e}").map_err(|e| e.to_string())?;
                }
            }
        }
        writeln!(out, "{file}: {agreed} of {} rows agree", rows.len())
            .map_err(|e| e.to_string())?;
    }
    Ok(all_agree)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir] = args.as_slice() else {
        let _ = writeln!(
            std::io::stderr().lock(),
            "usage: nkmath_crosscheck FIXTURE_DIRECTORY"
        );
        return ExitCode::from(2);
    };
    match run(Path::new(dir), &mut std::io::stdout().lock()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            let _ = writeln!(std::io::stderr().lock(), "nkmath_crosscheck: {e}");
            ExitCode::from(2)
        }
    }
}

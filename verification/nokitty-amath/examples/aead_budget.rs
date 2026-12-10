//! Advisory AES-GCM nonce budget for one key (NK-AMATH-006). Read-only: it prints an assessment and
//! changes nothing.
//!
//! ```text
//! cargo run --locked -q -p nokitty-amath --example aead_budget -- [--json] [INVOCATIONS_PER_HOLDER ...]
//! ```
//!
//! Each number is the seal count of one key object holding the same key bytes. With no number, the
//! example assesses one holder using its full 2^32 budget. Exit status: 0 within budget, 1 any other
//! verdict, 2 usage error.

use nokitty_amath::budget::{NonceScheme, Plan, Verdict, assess};
use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut json = false;
    let mut holders = Vec::new();
    for arg in std::env::args().skip(1) {
        if arg == "--json" {
            json = true;
        } else if let Ok(n) = arg.parse::<u64>() {
            holders.push(n);
        } else {
            let _ = writeln!(
                std::io::stderr().lock(),
                "usage: aead_budget [--json] [INVOCATIONS_PER_HOLDER ...]"
            );
            return ExitCode::from(2);
        }
    }
    if holders.is_empty() {
        holders.push(1 << 32);
    }
    let plan = Plan {
        scheme: NonceScheme::AesGcmRandom96,
        invocations_per_holder: holders,
        target: None,
    };
    let assessment = match assess(&plan) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(std::io::stderr().lock(), "aead_budget: {e}");
            return ExitCode::from(2);
        }
    };
    let text = if json {
        assessment.to_json()
    } else {
        assessment.explain()
    };
    if writeln!(std::io::stdout().lock(), "{text}").is_err() {
        return ExitCode::from(2);
    }
    if assessment.verdict == Verdict::WithinBudget {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

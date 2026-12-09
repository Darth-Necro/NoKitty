//! `recovery-model [--check] SCENARIO`: prints the advisory report for a scenario file. Reads one file,
//! writes nothing, opens no network connection.
#![forbid(unsafe_code)]

use nokitty_recovery_model::{Error, MAX_SCENARIO_BYTES, OracleCheck, parse, render};
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "usage: recovery-model [--check] SCENARIO\n\
  --check   also recompute the result by exhaustive enumeration (2^n states) and compare\n\
exit status: 0 report printed, 2 usage, 3 unreadable or invalid scenario, 4 the exact answer was refused, 5 oracle disagreement";

fn read_scenario(path: &str) -> Result<String, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open the scenario: {}", e.kind()))?;
    let mut text = String::new();
    file.take(u64::try_from(MAX_SCENARIO_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read the scenario as UTF-8 text: {}", e.kind()))?;
    Ok(text)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (check, path) = match args.as_slice() {
        [p] if p != "--check" && !p.starts_with("--") => (false, p.as_str()),
        [flag, p] if flag == "--check" && !p.starts_with("--") => (true, p.as_str()),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let text = match read_scenario(path) {
        Ok(t) => t,
        Err(message) => {
            eprintln!("recovery-model: {message}");
            return ExitCode::from(3);
        }
    };
    let model = match parse(&text) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("recovery-model: invalid scenario: {e}");
            return ExitCode::from(3);
        }
    };
    let label = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("scenario");
    match render(&model, label, check) {
        Ok(report) => {
            print!("{}", report.text);
            // The status comes from the structured result: report text can contain any word that a file
            // name or an event name can spell, so it must never be searched for a verdict.
            if report.oracle == OracleCheck::Disagrees {
                ExitCode::from(5)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e @ (Error::Overflow | Error::TooLarge | Error::TooManyEvents)) => {
            eprintln!("recovery-model: refused: {e}");
            ExitCode::from(4)
        }
        Err(e) => {
            eprintln!("recovery-model: {e}");
            ExitCode::from(3)
        }
    }
}

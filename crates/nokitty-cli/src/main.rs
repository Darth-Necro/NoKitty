//! `nokitty` executable entry point. It forwards the process arguments to `nokitty_cli::collect_args` and
//! `nokitty_cli::run` and writes the outcome; argument handling itself is in the library.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let outcome = match nokitty_cli::collect_args(std::env::args_os().skip(1)) {
        Ok(args) => nokitty_cli::run(&args),
        Err(refusal) => refusal,
    };

    // A failure to write to a closed pipe must not turn into a panic; report the
    // condition through the exit status instead.
    let mut status_ok = true;
    if !outcome.stdout.is_empty() {
        status_ok &= io::stdout()
            .lock()
            .write_all(outcome.stdout.as_bytes())
            .is_ok();
    }
    if !outcome.stderr.is_empty() {
        status_ok &= io::stderr()
            .lock()
            .write_all(outcome.stderr.as_bytes())
            .is_ok();
    }

    let code = if status_ok {
        u8::try_from(outcome.exit_code).unwrap_or(1)
    } else {
        1
    };
    ExitCode::from(code)
}

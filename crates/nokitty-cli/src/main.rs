//! `nokitty` executable entry point. All behavior is implemented in `nokitty_cli::run`.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    let outcome = nokitty_cli::run(&args);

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

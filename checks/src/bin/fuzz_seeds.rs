//! Writes the fuzz seeds under a directory, one subdirectory per target.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use rfc9162_checks::fuzz_harness::write_seeds;

fn main() -> ExitCode {
    let Some(root) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: fuzz_seeds DIR");
        return ExitCode::from(2);
    };
    match write_seeds(&root) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

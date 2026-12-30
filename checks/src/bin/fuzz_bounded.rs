//! Runs the cargo-fuzz binaries for a bounded number of iterations.
//!
//! `RFC9162_FUZZ_LIMIT` is the run count for each target, from 1 to
//! `MAX_LIMIT`. An absent value uses `FUZZ_RUNS`. Any other value exits with
//! status 2. `RFC9162_FUZZ_TOOLCHAIN` names the rustup toolchain and is
//! `nightly` when absent. The seeds are written under `target/fuzz-corpus/`
//! before libFuzzer starts. Arguments select targets, in the given order.

#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus};

use rfc9162_checks::fuzz_harness::{run_limit, write_seeds, MAX_INPUT, TARGETS};

fn main() -> ExitCode {
    match bounded() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("fuzz_bounded: {error}");
            ExitCode::FAILURE
        }
    }
}

fn bounded() -> Result<ExitCode, String> {
    let setting = match env::var("RFC9162_FUZZ_LIMIT") {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => Some(String::new()),
    };
    let limit = match run_limit(setting.as_deref()) {
        Some(limit) => limit,
        None => {
            eprintln!("RFC9162_FUZZ_LIMIT must be a whole number from 1 to 1000000");
            return Ok(ExitCode::from(2));
        }
    };
    let toolchain = env::var("RFC9162_FUZZ_TOOLCHAIN").unwrap_or_else(|_| "nightly".to_string());
    if !toolchain_name(&toolchain) {
        eprintln!("RFC9162_FUZZ_TOOLCHAIN must be a rustup toolchain name");
        return Ok(ExitCode::from(2));
    }
    let requested: Vec<OsString> = env::args_os().skip(1).collect();
    let mut selected = Vec::new();
    if requested.is_empty() {
        selected.extend(TARGETS.iter().map(|target| target.name));
    } else {
        for arg in &requested {
            let Some(target) = TARGETS.iter().find(|target| arg == target.name) else {
                eprintln!("unknown fuzz target {}", arg.to_string_lossy());
                return Ok(ExitCode::from(2));
            };
            selected.push(target.name);
        }
    }
    let root = repo_root()?;
    let work = root.join("target").join("fuzz-corpus");
    write_seeds(&work).map_err(|error| format!("write seeds: {error}"))?;
    let built = cargo(
        &root,
        &toolchain,
        &words(&["fuzz", "build", "--fuzz-dir", "fuzz"]),
    )?;
    if !built.success() {
        return Ok(exit_code(built));
    }
    for name in selected {
        let dir = work.join(name);
        let runs = format!("-runs={limit}");
        let max_len = format!("-max_len={MAX_INPUT}");
        let mut args = words(&["fuzz", "run", "--fuzz-dir", "fuzz", name]);
        args.push(dir.as_os_str().to_os_string());
        args.extend(words(&[
            "--",
            &runs,
            &max_len,
            "-timeout=10",
            "-rss_limit_mb=2048",
        ]));
        let status = cargo(&root, &toolchain, &args)?;
        if !status.success() {
            return Ok(exit_code(status));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn words(args: &[&str]) -> Vec<OsString> {
    args.iter().copied().map(OsString::from).collect()
}

fn repo_root() -> Result<PathBuf, String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .ok_or("the checks crate has no parent directory")?;
    root.canonicalize()
        .map_err(|error| format!("repository root: {error}"))
}

fn toolchain_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

/// `+toolchain` is a rustup argument. `CARGO`, set by `cargo run`, names the
/// toolchain binary and rejects that argument, so the runner calls `cargo` on `PATH`.
fn cargo(root: &Path, toolchain: &str, args: &[OsString]) -> Result<ExitStatus, String> {
    let mut command = Command::new("cargo");
    command.arg(format!("+{toolchain}"));
    command.args(args);
    command.current_dir(root);
    command.status().map_err(|error| format!("cargo: {error}"))
}

fn exit_code(status: ExitStatus) -> ExitCode {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from)
}

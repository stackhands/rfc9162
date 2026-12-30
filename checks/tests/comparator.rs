//! Comparator checks of the Lean 4 challenges in `formal/ComparatorChallenges/`.
//!
//! `RFC9162_COMPARATOR_MODE` selects the check. `comparator` requires the
//! Comparator binary named by `COMPARATOR`, or `comparator` on `PATH`.
//! `fallback` exports both statements with `formal/ExportStatement.lean` and
//! compares them. `auto`, the default, uses Comparator when it is installed.

use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MODELS: [&str; 8] = [
    "Merkle",
    "StorePath",
    "TurnFile",
    "DirSync",
    "SplitPoint",
    "HistoryLast",
    "TreeUnder",
    "FuzzInputs",
];

const PERMITTED: [&str; 3] = ["propext", "Quot.sound", "Classical.choice"];

#[derive(Debug, Deserialize)]
struct Config {
    challenge_module: String,
    solution_module: String,
    theorem_names: Vec<String>,
    permitted_axioms: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Comparator,
    Fallback,
}

fn formal() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../formal")
}

fn read_config(path: &str) -> Config {
    let text = fs::read_to_string(formal().join(path))
        .unwrap_or_else(|error| panic!("read {path}: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("parse {path}: {error}"))
}

fn mode() -> Mode {
    match std::env::var("RFC9162_COMPARATOR_MODE").as_deref() {
        Ok("comparator") => Mode::Comparator,
        Ok("fallback") => Mode::Fallback,
        Ok("auto") | Err(_) => Mode::Auto,
        Ok(other) => panic!("RFC9162_COMPARATOR_MODE {other} is not auto, comparator or fallback"),
    }
}

fn formal_requested() -> bool {
    match std::env::var("RFC9162_FORMAL") {
        Ok(value) => value == "1",
        Err(_) => {
            eprintln!("RFC9162_FORMAL is unset; the Comparator checks did not run");
            false
        }
    }
}

fn run(command: &mut Command) -> Output {
    command
        .output()
        .unwrap_or_else(|error| panic!("start {command:?}: {error}"))
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn checked(command: &mut Command) -> String {
    let output = run(command);
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}",
        text(&output)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn lake() -> String {
    std::env::var("LAKE").unwrap_or_else(|_| "lake".to_string())
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn find_program(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let path = PathBuf::from(name);
        return is_executable(&path).then_some(path);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

/// The lines of an export that state the theorem, without its axiom lines.
fn statement_lines(export: &str) -> Vec<&str> {
    export
        .lines()
        .filter(|line| !line.starts_with("axiom "))
        .collect()
}

/// Statement lines with the module removed from Lean's generated names.
///
/// Lean writes the module after `_@.` and after `_hygCtx.<digits>.`.
/// A declaration that merely starts with the same word stays as it is.
fn local_lines(export: &str, module: &str) -> Vec<String> {
    statement_lines(export)
        .into_iter()
        .map(|line| strip_generated_module(line, module))
        .collect()
}

fn strip_generated_module(line: &str, module: &str) -> String {
    let needle = format!("{module}.");
    let mut out = String::with_capacity(line.len());
    let mut index = 0;
    while index < line.len() {
        if line[index..].starts_with(&needle) && generated_module_at(line, index) {
            index += needle.len();
            continue;
        }
        let next = line[index..]
            .chars()
            .next()
            .expect("index is on a character");
        out.push(next);
        index += next.len_utf8();
    }
    out
}

fn generated_module_at(line: &str, at: usize) -> bool {
    if at >= 3 && line.as_bytes().get(at - 3..at) == Some(b"_@.") {
        return true;
    }
    let bytes = line.as_bytes();
    if at == 0 || bytes[at - 1] != b'.' {
        return false;
    }
    let before = &line[..at - 1];
    let Some(dot) = before.rfind('.') else {
        return false;
    };
    let segment = &before[dot + 1..];
    !segment.is_empty()
        && segment.bytes().all(|byte| byte.is_ascii_digit())
        && before[..dot].ends_with("_hygCtx")
}

/// The axioms an export records.
fn exported_axioms(export: &str) -> Vec<&str> {
    export
        .lines()
        .filter_map(|line| line.strip_prefix("axiom "))
        .collect()
}

fn export_module(module: &str, theorems: &[String]) -> String {
    checked(
        Command::new(lake())
            .args(["env", "lean", "--run", "ExportStatement.lean", module])
            .args(theorems)
            .current_dir(formal()),
    )
}

fn check_axioms(config: &Config, export: &str) {
    let theorems = export
        .lines()
        .filter(|line| line.starts_with("theorem "))
        .count();
    assert_eq!(
        theorems,
        config.theorem_names.len(),
        "{} exported {theorems} theorems",
        config.solution_module
    );
    for axiom in exported_axioms(export) {
        assert!(
            PERMITTED.contains(&axiom) && config.permitted_axioms.iter().any(|a| a == axiom),
            "{} uses the axiom {axiom}",
            config.solution_module
        );
    }
}

fn fallback(config: &Config, index: usize) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("comparator-fallback");
    fs::create_dir_all(&dir).expect("fallback directory");
    let challenge = export_module(&config.challenge_module, &config.theorem_names);
    let solution = export_module(&config.solution_module, &config.theorem_names);
    fs::write(dir.join(format!("{index}-challenge.txt")), &challenge).expect("challenge export");
    fs::write(dir.join(format!("{index}-solution.txt")), &solution).expect("solution export");
    assert_eq!(
        local_lines(&challenge, &config.challenge_module),
        local_lines(&solution, &config.solution_module),
        "{} does not state the theorems of {}",
        config.solution_module,
        config.challenge_module
    );
    check_axioms(config, &solution);
    eprintln!(
        "comparator-check: fallback accepted {} against {}",
        config.solution_module, config.challenge_module
    );
}

fn comparator(binary: &Path, path: &str) {
    let output = checked(
        Command::new(lake())
            .args(["env"])
            .arg(binary)
            .arg(path)
            .current_dir(formal()),
    );
    eprint!("{output}");
    eprintln!("comparator-check: Comparator accepted {path}");
}

fn config_path(model: &str) -> String {
    format!("ComparatorChallenges/{model}.json")
}

fn theorem_names(source: &str) -> Vec<String> {
    let mut names: Vec<String> = source
        .lines()
        .filter_map(|line| line.strip_prefix("theorem "))
        .map(|rest| rest.split([' ', ':']).next().unwrap_or(rest).to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn every_challenge_permits_only_the_standard_axioms() {
    for model in MODELS {
        let path = config_path(model);
        let config = read_config(&path);
        assert_eq!(config.solution_module, model, "{path}");
        for axiom in &config.permitted_axioms {
            assert!(
                PERMITTED.contains(&axiom.as_str()),
                "{path} permits {axiom}"
            );
        }
        let module = config.challenge_module.replace('.', "/") + ".lean";
        let challenge = fs::read_to_string(formal().join(&module)).expect("challenge module");
        let solution =
            fs::read_to_string(formal().join(format!("{model}.lean"))).expect("solution module");
        let mut challenged = config.theorem_names.clone();
        challenged.sort();
        assert_eq!(challenged, theorem_names(&challenge), "{module}");
        assert_eq!(
            challenged,
            theorem_names(&solution),
            "every theorem of {model} is challenged once"
        );
    }
}

#[test]
fn every_solution_has_a_challenge() {
    let check = fs::read_to_string(formal().join("check.sh")).expect("check.sh");
    let mut accepted: Vec<&str> = check
        .lines()
        .filter_map(|line| line.strip_prefix("lean_ok "))
        .filter_map(|file| file.strip_suffix(".lean"))
        .collect();
    accepted.sort_unstable();
    let mut models = MODELS.to_vec();
    models.sort_unstable();
    assert_eq!(accepted, models);
}

#[test]
fn statement_lines_drop_the_axiom_lines() {
    let export = "theorem t\ntype x\naxiom propext\nend\n";
    assert_eq!(statement_lines(export), ["theorem t", "type x", "end"]);
    assert_eq!(exported_axioms(export), ["propext"]);
}

#[test]
fn local_lines_drop_the_module_inside_generated_names() {
    let export = "dep TurnFile.directory def (lam x._@.TurnFile.3._hyg.1 d) (lam y._@.9._hygCtx.21.TurnFile.4._hyg.5 d)\n";
    assert_eq!(
        local_lines(export, "TurnFile"),
        ["dep TurnFile.directory def (lam x._@.3._hyg.1 d) (lam y._@.9._hygCtx.21.4._hyg.5 d)"]
    );
}

#[test]
fn comparator_checks_every_challenge() {
    if !formal_requested() {
        return;
    }
    let mode = mode();
    let named = std::env::var("COMPARATOR").unwrap_or_else(|_| "comparator".to_string());
    let binary = if mode == Mode::Fallback {
        None
    } else {
        find_program(&named)
    };
    if mode == Mode::Comparator {
        assert!(binary.is_some(), "{named} is absent from PATH");
    }
    checked(
        Command::new(lake())
            .args(["build", "Solutions", "ComparatorChallenges"])
            .current_dir(formal()),
    );
    for (index, model) in MODELS.iter().enumerate() {
        let path = config_path(model);
        let config = read_config(&path);
        match &binary {
            Some(binary) => comparator(binary, &path),
            None => fallback(&config, index),
        }
    }
}

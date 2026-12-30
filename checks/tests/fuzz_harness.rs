//! The bounded deterministic fuzz harness in the normal test suite.

use std::path::PathBuf;

use rfc9162_checks::fuzz_harness::{
    bounded, fuzz_limit, inputs, limit_from, mutate, pack_file, replay, run_limit, write_seeds,
    Rng, Target, DEFAULT_LIMIT, FUZZ_RUNS, MAX_INPUT, MAX_LIMIT, MAX_PACK, PACK_NAME, SEED,
    TARGETS,
};

#[test]
fn every_target_replays_its_corpus_and_mutations() {
    let limit = fuzz_limit();
    assert!((1..=MAX_LIMIT).contains(&limit));
    for target in TARGETS {
        let ran = replay(target, limit);
        assert_eq!(ran, target.corpus.len() + 1 + limit, "{}", target.name);
    }
}

#[test]
fn replay_is_deterministic_and_starts_with_the_corpus() {
    for target in TARGETS {
        assert!(!target.corpus.is_empty(), "{}", target.name);
        let first = inputs(target, 16);
        let second = inputs(target, 16);
        assert_eq!(first, second, "{}", target.name);
        for (index, entry) in target.corpus.iter().enumerate() {
            assert_eq!(first[index], entry.to_vec(), "{}", target.name);
        }
        assert!(first[target.corpus.len()].is_empty(), "{}", target.name);
    }
}

#[test]
fn mutations_cycle_the_corpus_and_the_empty_input() {
    fn idle(_data: &[u8]) {}

    let empty = Target {
        name: "empty-corpus",
        corpus: &[],
        run: idle,
    };
    let prefix = inputs(&empty, 0);
    assert_eq!(prefix, vec![Vec::<u8>::new()]);
    let wrapped = inputs(&empty, 2);
    let mut rng = Rng::new(SEED);
    assert_eq!(wrapped[0], Vec::<u8>::new());
    assert_eq!(wrapped[1], mutate(prefix[0].as_slice(), &mut rng));
    assert_eq!(wrapped[2], mutate(prefix[0].as_slice(), &mut rng));
    assert_eq!(
        inputs(&empty, MAX_LIMIT + 3).len(),
        1 + MAX_LIMIT,
        "the empty corpus is still capped"
    );

    for target in TARGETS {
        let width = target.corpus.len() + 1;
        let base = inputs(target, 0);
        assert_eq!(base.len(), width, "{}", target.name);
        assert!(base[width - 1].is_empty(), "{}", target.name);
        for (index, entry) in target.corpus.iter().enumerate() {
            assert_eq!(base[index], entry.to_vec(), "{}", target.name);
        }
        let limit = width + 1;
        let got = inputs(target, limit);
        assert_eq!(got.len(), width + limit, "{}", target.name);
        assert_eq!(&got[..width], base.as_slice(), "{}", target.name);
        let mut rng = Rng::new(SEED);
        for step in 0..limit {
            let expected = mutate(&base[step % width], &mut rng);
            assert_eq!(got[width + step], expected, "{} step {step}", target.name);
        }
    }
}

#[test]
fn every_target_has_a_cargo_fuzz_binary() {
    let checks = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fuzz = checks.join("../fuzz");
    let manifest = std::fs::read_to_string(fuzz.join("Cargo.toml")).expect("fuzz/Cargo.toml");
    let runner = std::fs::read_to_string(checks.join("src/bin/fuzz_bounded.rs")).expect("runner");
    let pixi = std::fs::read_to_string(checks.join("../pixi.toml")).expect("pixi.toml");
    assert!(runner.contains("TARGETS"), "the runner walks every target");
    assert!(
        runner.contains("run_limit"),
        "the runner reads the run limit"
    );
    assert!(
        runner.contains("write_seeds"),
        "the runner writes the seeds"
    );
    assert!(
        runner.contains("MAX_INPUT"),
        "the runner bounds the input length"
    );
    assert!(
        pixi.contains("--bin fuzz_bounded"),
        "pixi run fuzz starts the runner"
    );
    for target in TARGETS {
        assert!(
            manifest.contains(&format!("name = \"{}\"", target.name)),
            "{}",
            target.name
        );
        let body = std::fs::read_to_string(
            fuzz.join("fuzz_targets")
                .join(format!("{}.rs", target.name)),
        )
        .expect("cargo-fuzz target");
        assert!(
            body.contains(&format!(
                "rfc9162_checks::fuzz_harness::{}(data)",
                target.name
            )),
            "{}",
            target.name
        );
    }
}

#[test]
fn the_cargo_fuzz_run_count_refuses_a_bad_limit() {
    assert_eq!(run_limit(None), Some(FUZZ_RUNS));
    assert_eq!(run_limit(Some("1")), Some(1));
    assert_eq!(run_limit(Some(&MAX_LIMIT.to_string())), Some(MAX_LIMIT));
    assert_eq!(run_limit(Some("0007")), Some(7));
    assert_eq!(run_limit(Some("")), None);
    assert_eq!(run_limit(Some("0")), None);
    assert_eq!(run_limit(Some("many")), None);
    assert_eq!(run_limit(Some(" 7 ")), None);
    assert_eq!(run_limit(Some("+7")), None);
    assert_eq!(run_limit(Some("-1")), None);
    assert_eq!(run_limit(Some(&(MAX_LIMIT + 1).to_string())), None);
    assert_eq!(run_limit(Some(&"9".repeat(40))), None);
}

#[test]
fn seeds_round_trip_as_byte_files() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    write_seeds(dir.path()).expect("seeds");
    for target in TARGETS {
        for (index, seed) in target.corpus.iter().enumerate() {
            let path = dir.path().join(target.name).join(format!("seed-{index}"));
            assert_eq!(
                std::fs::read(&path).expect("seed file"),
                *seed,
                "{}",
                target.name
            );
        }
    }
}

#[test]
fn the_limit_stays_inside_the_bound() {
    assert!((1..=MAX_LIMIT).contains(&DEFAULT_LIMIT));
    assert_eq!(limit_from(None), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some("0")), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some("many")), DEFAULT_LIMIT);
    assert_eq!(
        limit_from(Some(&(MAX_LIMIT + 1).to_string())),
        DEFAULT_LIMIT
    );
    assert_eq!(limit_from(Some("")), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some("   ")), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some("-7")), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some("+0")), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some("+")), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some(&"9".repeat(40))), DEFAULT_LIMIT);
    assert_eq!(limit_from(Some(" 7 ")), 7);
    assert_eq!(limit_from(Some("\t7\n")), 7);
    assert_eq!(limit_from(Some("+7")), 7);
    assert_eq!(limit_from(Some(" +7 ")), 7);
    assert_eq!(limit_from(Some("007")), 7);
    assert_eq!(
        limit_from(Some(&format!("+{}", MAX_LIMIT + 1))),
        DEFAULT_LIMIT
    );
    assert_eq!(limit_from(Some(&MAX_LIMIT.to_string())), MAX_LIMIT);
}

#[test]
fn inputs_are_cut_to_their_bounds() {
    let long = vec![3u8; MAX_INPUT + 10];
    assert_eq!(bounded(&long).len(), MAX_INPUT);
    assert_eq!(pack_file(&long).len(), MAX_PACK - 1);
    for byte in 0u8..8 {
        let mut input = vec![0u8; MAX_PACK];
        input[0] = byte;
        let written = pack_file(&input).len();
        if byte % 4 == 3 {
            assert_eq!(written, MAX_PACK - 1, "byte {byte}");
        } else {
            assert!(written > MAX_PACK, "byte {byte}");
        }
    }
    assert!(!PACK_NAME.contains(['/', '\\', '\0']));
    assert_ne!(PACK_NAME, "..");
}

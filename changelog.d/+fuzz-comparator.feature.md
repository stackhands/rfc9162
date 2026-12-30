Eleven bounded fuzz targets cover the parsers and verifiers of the three crates.
The targets reach head material, inclusion and consistency paths, checkpoints, tile layouts and tiles.
They also reach the tile reader, packs, runs, ledger lines and sidecar changes.
The test suite replays the seeds of each target.
`pixi run fuzz` runs each cargo-fuzz target through `checks/src/bin/fuzz_bounded.rs`.
`formal/check.sh` also runs Comparator checks for every Lean 4 model in `formal/`.

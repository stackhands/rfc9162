# Fuzzing rfc9162

`checks/src/fuzz_harness.rs` defines one target for each family of parsers and verifiers.
Every target cuts its input to 64 KiB.
The seeds of each target are byte literals in that file.
Only the pack target touches the file system.
It opens one fixed file name inside a temporary directory of its own.

## Replay in the test suite

`pixi run fuzz-replay` replays the seeds, the empty input, and a fixed sequence of mutations.
That task runs `cargo test --locked -p rfc9162-checks --test fuzz_harness`.
`RFC9162_FUZZ_LIMIT` sets the number of mutations per target.
The replay trims the value and parses it as a whole number, so `" 7 "`, `"+7"` and `"007"` are 7.
An unset, empty, non-Unicode or unparsable value uses 128, and so does zero or a value above 1000000.

## Targets

| Target | Checks |
|---|---|
| `head` | `from_hex` and `Head::from_material` accept only the text that `hex` and `Head::checked_material` write. |
| `inclusion` | A generated inclusion path verifies, and a changed leaf, index or path is refused. |
| `consistency` | A generated consistency path verifies, and a changed root or path is refused. |
| `checkpoint` | Checkpoints, notes and base64 round-trip, and a changed signature or cosignature is refused. |
| `layout` | Tile paths and the tree state parse only their canonical spelling, and the turn lock check refuses a lock whose order differs. |
| `tiles` | Hash tiles, entry bundles, Bloom filters, key sidecars and the manifest round-trip. |
| `reader` | Over a changed store, an entry or inclusion path that `Reader` returns matches the trusted tree when `Reader` has the trusted size and root, and a leaf hash, range root, inclusion path or consistency path that `TileHashReader` returns matches that tree. |
| `pack` | A pack file opens without a panic, and compaction keeps every live path. |
| `runs` | Run manifests round-trip, and every index hit carries an inclusion path that verifies. |
| `ledger` | Ledger lines seal and parse to the same bytes, and ledger proofs verify against the signed head. |
| `sidecar` | Sidecar paths and selections follow their rules, the first child checkpoint needs no consistency path, and a larger child checkpoint after it does. |

## Running cargo-fuzz

The binaries in `fuzz/fuzz_targets/` call the same targets.
They need a nightly toolchain and `cargo-fuzz`.

```sh
cargo install cargo-fuzz
pixi run fuzz
```

`pixi run fuzz` runs `checks/src/bin/fuzz_bounded.rs`.
That runner writes the seeds under `target/fuzz-corpus/` and runs each target for `RFC9162_FUZZ_LIMIT` runs.
A missing value uses 1000 runs.
Any other value must be decimal digits from 1 to 1000000, with no sign and no surrounding space.
Leading zeros still count, so `0007` is 7 runs.
Every other value makes the runner exit 2, including `" 7 "`, `"+7"`, an empty value and a non-Unicode value.
`RFC9162_FUZZ_TOOLCHAIN` names the toolchain, and a missing value uses nightly.
`pixi run fuzz -- head` runs only the `head` target.
An unknown target name makes the runner exit 2.
`cargo run --locked -p rfc9162-checks --bin fuzz_seeds -- DIR` writes the seeds under `DIR`.

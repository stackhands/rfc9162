# Contributing

## Checks

`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` are what CI runs, on the toolchain `rust-toolchain.toml` pins.
CI also runs `cargo publish --dry-run` for each crate, so a manifest that cannot be packaged fails before a tag exists.

`pixi run formal` runs `formal/check.sh`, which runs the Lean 4, Temporal Logic of Actions and Comparator checks.
Install `elan` so that `lean` is on `PATH`.
`formal/lean-toolchain` pins `leanprover/lean4:v4.34.1`.
`elan` reads that pin from `formal/`.
The first Lean run needs the network to fetch that pin.
Install `java` for the Temporal Logic of Actions model checker.
`TLA2TOOLS` names `tla2tools.jar`.
From the top of the repository, pass that jar to the formal task:

```sh
TLA2TOOLS=/path/to/tla2tools.jar pixi run formal
```

`pixi run fuzz-replay` replays the fuzz seeds in the test suite.
`pixi run fuzz` runs `checks/src/bin/fuzz_bounded.rs` on the cargo-fuzz targets.
`fuzz/README.md` lists the targets.
`pixi run comparator` and `pixi run comparator-fallback` run the Comparator checks alone.

## Changelog entries

Do not edit `CHANGELOG.md` in a pull request.
Add one fragment per change under `changelog.d/` instead, named `<PR number>.<type>.md`.
The type is one of `feature`, `bugfix`, `doc`, `removal` or `misc`.
A change with no pull request yet can use `+<branch>.<type>.md`.
Write the entry as one Markdown bullet body, one sentence per line, with no leading dash.
At release time `towncrier build --version X.Y.Z` collects the fragments into `CHANGELOG.md` and removes them.
CI runs `towncrier build --draft --version V`, with V the workspace version in `Cargo.toml`, and fails a fragment whose name is not one of those types.

## Versions

The version is written by hand once, in `[workspace.package]` in `Cargo.toml`.
The `rfc9162` pin under `[workspace.dependencies]` is a cogapp block that follows it: after changing the version run `cog -r @cogfiles.txt` (cogapp, not cocogitto; both install a command named `cog`).
CI runs `cog --check @cogfiles.txt` and fails a pin that has drifted.

## Releases

The three crates release together at the workspace version.

1. Set the version in `Cargo.toml` and run `cog -r @cogfiles.txt`.
2. `towncrier build --version X.Y.Z`, then commit the manifest, the lockfile and the changelog.
3. Tag `vX.Y.Z` and push the tag.

The publish workflow checks that the tag is the workspace version, then publishes `rfc9162`, `rfc9162-tiles` and `rfc9162-log` in that order.
It takes its token from crates.io Trusted Publishing; while the repository is not configured there, the run says so and the three crates are published by hand, in that order, with `cargo publish --locked -p CRATE` from the tag's checkout.
The release workflow writes a GitHub release whose notes are that version's changelog section.

### What protects a release

Both workflows start with an ancestry check: the tagged commit must be an ancestor of `main`, or nothing is published.
The check stops a tag pushed on the wrong commit by mistake.
It does not stop a person with write access who tags a commit carrying its own edited workflow: the workflow that runs is the one in the tagged commit, and that copy can drop the check.
Repository settings cover that case:

- a tag ruleset on `v*` that restricts who creates, moves or deletes release tags.
- the `release` environment, which the `release` job of `release.yml` (`contents: write`) and the `publish` job of `publish.yml` (`id-token: write`) run in. The environment has a required reviewer and a deployment rule that admits `v*` tags only, so no workflow copy reaches those permissions without a second person approving the run.

Each of the two jobs waits for an approval of its `release` deployment; approve it after checking the run is for the tag just pushed.

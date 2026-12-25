# Contributing

## Checks

`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` are what CI runs, on the toolchain `rust-toolchain.toml` pins.
CI also runs `cargo publish --dry-run` for each crate, so a manifest that cannot be packaged fails before a tag exists.

`pixi run formal` runs `formal/check.sh`, which runs the Lean 4 checks and the Temporal Logic of Actions checks.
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

## Changelog entries

Do not edit `CHANGELOG.md` in a pull request.
Add one fragment per change under `changelog.d/` instead, named `<PR number>.<type>.md`.
The type is one of `feature`, `bugfix`, `doc`, `removal` or `misc`.
A change with no pull request yet can use `+<branch>.<type>.md`.
Write the entry as one Markdown bullet body, one sentence per line, with no leading dash.
A release collects the fragments into `CHANGELOG.md` and removes them.
CI fails a fragment whose name has another type.

## Releases

The [release guide](https://github.com/stackhands/.github/blob/main/RELEASING.md) has the steps.
`main` takes changes from pull requests only, so a release gets a branch `chore/release-X.Y.Z`.
The three crates release together at the version of the workspace.

`publish.yml` uploads `rfc9162`, `rfc9162-tiles` and `rfc9162-log` to crates.io with Trusted Publishing, and `release.yml` attaches the static `rfc9162-sidecar` programs to the GitHub release.
The jobs of both run in the environment `release`.

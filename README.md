<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/logo/logo-dark.svg">
    <img src="branding/logo/logo-light.svg" alt="rfc9162" width="360">
  </picture>
</p>

# rfc9162

Rust crates for an append-only Merkle log hashed as [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) (Certificate Transparency Version 2.0). A log gives each reader an inclusion proof for one entry and a consistency proof between two signed tree heads.

The guide, <https://stackhands.github.io/rfc9162/>, is built from Org-mode under [`docs/orgmode/`](docs/orgmode/index.org) with Sphinx, Shibuya, and rustdoc: [getting started](docs/orgmode/tutorials/getting-started.org), [tutorial](docs/orgmode/tutorials/build-a-log.org), [how-to guides](docs/orgmode/howto/index.org), [why rfc9162](docs/orgmode/explanation/vs-other-logs.org), [explanation](docs/orgmode/explanation/index.org), and [reference](docs/orgmode/reference/index.org). `pixi run -e docs docbld` (or `scripts/build-docs.sh`) builds the full site and rustdoc.

| Crate | Role |
| --- | --- |
| [`rfc9162`](crates/rfc9162) | Leaf hashes, the root, inclusion and consistency proofs, and the `Head` a caller signs. |
| [`rfc9162-tiles`](crates/rfc9162-tiles) | Tiled storage in the C2SP tlog-tiles layout, key sidecars, and Ed25519 signed checkpoints. |
| [`rfc9162-log`](crates/rfc9162-log) | Sorted runs whose manifests are log entries, so a checkpoint covers the index, plus the `rfc9162-sidecar` binary. |

## Install

The three crates share one version. Install the same version of each.
Minimum supported Rust version (MSRV): Rust 1.85.

```text
cargo add rfc9162@0.16.0
cargo add rfc9162-tiles@0.16.0
cargo add rfc9162-log@0.16.0
```

`rfc9162-log` installs the sidecar binary:

```text
cargo install rfc9162-log --version 0.16.0 --locked
```

## Specifications

- RFC 9162, Certificate Transparency Version 2.0: <https://www.rfc-editor.org/rfc/rfc9162>
- C2SP tlog-tiles: <https://c2sp.org/tlog-tiles>
- C2SP tlog-checkpoint: <https://c2sp.org/tlog-checkpoint>
- C2SP signed-note: <https://c2sp.org/signed-note>
- C2SP tlog-cosignature: <https://c2sp.org/tlog-cosignature>

The `rfc9162` tests carry the RFC 6962 test vectors, which RFC 9162 keeps.

## Development

```text
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`pixi run formal` runs `formal/check.sh`, which runs the Lean 4, Temporal Logic of Actions and Comparator checks.
`lean` and `java` come from `PATH`.
`TLA2TOOLS` names `tla2tools.jar`.
Install `elan` so that `lean` is on `PATH`.
`formal/lean-toolchain` pins `leanprover/lean4:v4.34.1`.
`elan` reads that pin from `formal/`.
The first Lean run needs the network to fetch that pin.
Install `java` for the Temporal Logic of Actions model checker.
From the top of the repository, pass that jar to the formal task:

```sh
TLA2TOOLS=/path/to/tla2tools.jar pixi run formal
```

[`formal/COVERAGE.md`](formal/COVERAGE.md) says what each check covers.

`pixi run fuzz-replay` replays the fuzz seeds in the test suite.
`pixi run fuzz` runs `checks/src/bin/fuzz_bounded.rs` on the cargo-fuzz targets.
`fuzz/README.md` lists the targets.
`pixi run comparator` and `pixi run comparator-fallback` run the Comparator checks alone.

`CONTRIBUTING.md` has the changelog fragments, the version pin and the release steps. The crates were split out of [deedar](https://github.com/leidarljos/deedar). MIT.

Copyright (c) rfc9162 developers

## Lesson

The [stackhands lesson](https://supersurf.rgoswami.me/stackhands/) runs `rfc9162-sidecar` on a production cluster. Each step shows the command, the output it printed, and the EasyBuild, EESSI and Slurm commands that do the same job by hand. Its [reference page](https://supersurf.rgoswami.me/stackhands/reference.html) maps every command to an episode.

- [Live rebuilds, durable logs and provenance](https://supersurf.rgoswami.me/stackhands/05-safe-rebuilds-logs-and-provenance.html)

<!-- stackhands:begin -->
## Part of stackhands

rfc9162 is one of the [stackhands](https://github.com/stackhands) tools for building, installing and maintaining an HPC software stack with EasyBuild on top of EESSI. See [supersurf.rgoswami.me](https://supersurf.rgoswami.me/) for the full stack walkthrough and comparison with stock EasyBuild, EESSI and Slurm.

| Tool | Job | Docs |
|---|---|---|
| [eb-stack](https://github.com/stackhands/eb-stack) | Turn conda-forge, Spack, PyPI, CRAN and Cargo recipes into easyconfigs; solve, shard and plan an EasyBuild build list | [docs](https://eb-stack.rgoswami.me/) |
| [eb-staged-rebuild](https://github.com/stackhands/eb-staged-rebuild) | Rebuild an installation beside the live one and swap it in, for a stack outside CernVM-FS that jobs read during the rebuild | [docs](https://stackhands.github.io/eb-staged-rebuild/) |
| [eessi-arch-guard](https://github.com/stackhands/eessi-arch-guard) | Reload EESSI and apply hardware-keyed [[env]] rules in a Slurm task that inherited a stack loaded for another CPU or GPU, as srun from a login shell does | [docs](https://stackhands.github.io/eessi-arch-guard/) |
| [eb-local](https://github.com/stackhands/eb-local) | Build on EESSI-extend inside a Slurm job's node-local disk, compile with RPATH, list/uninstall per CPU target, and export/promote/import signed relocatable module closures | [docs](https://stackhands.github.io/eb-local/) |
| [eb-keep-logs](https://github.com/stackhands/eb-keep-logs) | Keep a failed EasyBuild command's own output, which --tmp-logdir does not; rotate a pipeline's log tree | [docs](https://stackhands.github.io/eb-keep-logs/) |
| [eb-pipeline](https://github.com/stackhands/eb-pipeline) | Drive a site's EasyBuild builds and signed closure publication from one site file, through eb-stack, eb-local, eb-staged-rebuild and eb-keep-logs | [docs](https://stackhands.github.io/eb-pipeline/) |
| **rfc9162** | Append-only Merkle logs hashed as RFC 9162, with tiled storage and signed checkpoints | [docs](https://stackhands.github.io/rfc9162/) |
| [zig-common](https://github.com/stackhands/zig-common) | The shared Zig library under the Zig tools: system calls, checked files, ELF/relocation/swap primitives, and child processes | [docs](https://stackhands.github.io/zig-common/) |
| [easybuild-workflow-template](https://github.com/stackhands/easybuild-workflow-template) | Content-addressed Snakemake workflow template for reproducible EasyBuild user prefixes and closure exports on EESSI | [docs](https://stackhands.github.io/easybuild-workflow-template/) |
<!-- stackhands:end -->

Package the workspace together in the tokenless `publish` workflow job and publish each crate with `cargo publish --locked --no-verify -p` so inter-crate releases succeed on crates.io.

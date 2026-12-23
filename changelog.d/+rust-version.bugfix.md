The crates build with Rust 1.85 again, the version they state, when the versions of the lock file are used, as by `cargo install rfc9162-log --locked`.
The lock file held `sha2` 0.11.3, which needs Rust 1.88; it holds 0.11.0 now, and CI runs the suite with Rust 1.85 as well.

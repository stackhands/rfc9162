//! Consolidated integration tests for `rfc9162-tiles` (`autotests = false`).
//!
//! Keeps `pack_scan` (`#[global_allocator]`), `shared` (`current_exe`), and `store` (`current_exe`)
//! as standalone test binaries while combining the remaining 6 suites into a single harness.

mod checkpoint;
mod index;
mod log;
mod pack;
mod proofs;
mod tiles;

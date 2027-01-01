//! Consolidated integration tests for `rfc9162-log` (`autotests = false`).
//!
//! Keeps `shared` (`current_exe`) as a standalone test binary while combining the remaining 4
//! suites and `common` helpers into a single harness.

mod common;

mod ledger;
mod sidecar;
mod sidecar_cli;
mod store;

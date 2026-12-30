//! The cargo-fuzz binary for the `head` target.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rfc9162_checks::fuzz_harness::head(data);
});

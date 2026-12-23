//! Threads and processes on a real CPU: `carrick-kernel` with a personality of its own. `tests/kernel.rs`
//! and `tests/kernel_*.rs` start it.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod row_tests;

/// It only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}

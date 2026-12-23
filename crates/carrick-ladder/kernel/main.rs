//! `kernel-test`: the kernel as it ships, with the personalities that the ladder needs. `tests/line.rs`
//! starts it through the host library.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod test_kernel;

/// It only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}

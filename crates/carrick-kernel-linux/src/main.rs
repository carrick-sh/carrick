//! The kernel as it ships, with Linux as its only personality.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod kernel;

/// It only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}

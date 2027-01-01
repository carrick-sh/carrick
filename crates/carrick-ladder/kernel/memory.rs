//! `carrick-mem` on a real CPU, before there is a kernel, and what needs no more than that: how a Linux program
//! gets into its space. `tests/{memory,space,shared,moves,code,load}.rs` start it.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod code_tests;
#[cfg(target_os = "none")]
mod cx;
#[cfg(target_os = "none")]
mod file_tests;
#[cfg(target_os = "none")]
mod load_tests;
#[cfg(target_os = "none")]
mod mapped_file_tests;
#[cfg(target_os = "none")]
mod memory_tests;
#[cfg(target_os = "none")]
mod move_tests;
#[cfg(target_os = "none")]
mod new_pages_tests;
#[cfg(target_os = "none")]
mod object_tests;
#[cfg(target_os = "none")]
mod shared_tests;
#[cfg(target_os = "none")]
mod space_tests;
#[cfg(target_os = "none")]
mod start;

/// It only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}

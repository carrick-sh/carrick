//! How a Linux program gets into its space, on this machine's real CPUs: `kernel/load_tests.rs` says what each test
//! does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these stops")]
mod machine;

use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::MEMORY;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("memory", MEMORY));
fn passes(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

#[test]
fn a_segment_that_starts_inside_a_page() {
    passes("a_segment_that_starts_inside_a_page", 2_000);
}
#[test]
fn a_stack_ends_at_a_hole() {
    passes("a_stack_ends_at_a_hole", 2_000);
}
#[test]
fn a_program_too_big_for_memory_is_not_started() {
    let end = passes("a_program_too_big_for_memory_is_not_started", 1);
    println!("{} times it ran out on the way", end.out[3]);
}
#[test]
fn a_file_that_is_no_program_is_refused() {
    passes("a_file_that_is_no_program_is_refused", 100);
}

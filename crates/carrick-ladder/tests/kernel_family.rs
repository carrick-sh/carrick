//! Slice 2's processes on this machine's real CPUs: `kernel/row_tests/family.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these stops")]
mod machine;

use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::ROWS;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));
fn passes(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

#[test]
fn who_gives_way_goes_last() {
    passes("who_gives_way_goes_last", 200);
}
#[test]
fn a_long_loop_breathes() {
    passes("a_long_loop_breathes", 200);
}
#[test]
fn a_personality_changes_a_thread_pointer() {
    passes("a_personality_changes_a_thread_pointer", 200);
}

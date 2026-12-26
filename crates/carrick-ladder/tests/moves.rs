//! Mappings that move to another place, or get longer, on this machine's real CPUs: `kernel/move_tests.rs` says what each test does.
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
fn a_move_costs_exactly_this() {
    passes("a_move_costs_exactly_this", 50);
}
#[test]
fn a_child_keeps_what_its_parent_moves() {
    passes("a_child_keeps_what_its_parent_moves", 50);
}
#[test]
fn a_move_to_the_next_pages() {
    passes("a_move_to_the_next_pages", 500);
}
#[test]
fn a_longer_mapping_is_one() {
    passes("a_longer_mapping_is_one", 500);
}
#[test]
fn a_touch_beside_a_move() {
    passes("a_touch_beside_a_move", 300);
}
#[test]
fn new_pages_stay_out_of_a_move() {
    passes("new_pages_stay_out_of_a_move", 240);
}
/// Nothing passes or fails here but by itself, so only a person runs it, with nothing else on the machine. The kernel's own
/// checks would be measured too, so they are off:
///
/// ```sh
/// CARGO_PROFILE_CHECKED_DEBUG_ASSERTIONS=false CARGO_TARGET_DIR=target/times \
///     cargo test -p carrick-ladder --test moves moves_in_time -- --ignored --nocapture
/// ```
#[test]
#[ignore = "it only measures"]
fn moves_in_time() {
    println!("Ticks of the CPU's clock for each 2 MiB that a move takes along");
    println!("CPUs   to the same place in 2 MiB   to another");
    for cpus in [1, 2, 4, 8] {
        let end = machine::passes_with(&KERNEL, "moves_in_time", cpus, 50);
        let [.., even, uneven, _, _] = end.out;
        println!("{cpus:4} {even:28} {uneven:12}")
    }
}

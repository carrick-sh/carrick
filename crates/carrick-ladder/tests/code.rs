//! New code on this machine's real CPUs: `kernel/code_tests.rs` says what each test does.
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
fn code_runs_whichever_way_it_comes() {
    passes("code_runs_whichever_way_it_comes", 5_000);
}
#[test]
fn code_runs_once_it_may() {
    passes("code_runs_once_it_may", 5_000);
}
#[test]
fn moved_code_runs() {
    passes("moved_code_runs", 500);
}
/// A fork holds the list of mappings for as long as it says for each page, and every touch waits for that. The kernel's own
/// checks would be measured too, so whoever wants the times turns them off:
///
/// ```sh
/// CARGO_PROFILE_CHECKED_DEBUG_ASSERTIONS=false CARGO_TARGET_DIR=target/times \
///     cargo test -p carrick-ladder --test code a_big_space -- --nocapture
/// ```
#[test]
fn a_big_space_is_written_again() {
    let end = passes("a_big_space_is_written_again", 20);
    let [own, fork, shared, last, ..] = end.out;
    println!(
        "nanoseconds for each page, the best of 20: its own {own}, a fork {fork}, shared {shared}, \
         and shared with nobody any more {last}"
    );
}
/// How often a program hears of a page that was mapped just now. Only a real Arm CPU can refuse it that page, and seldom
/// does, so a Mac tries far more often. Our own arm64 CPU looks at the tables no sooner than it comes to the read, and an
/// x86-64 one shouldn't refuse it either. What each round has on every CPU is a page that comes after a refusal, and
/// before the kernel looks.
const PAGES_JUST_MAPPED: u32 = if cfg!(target_os = "macos") {
    1_000_000
} else {
    5_000
};
#[test]
fn a_page_mapped_just_now() {
    let rounds = PAGES_JUST_MAPPED;
    let end = passes("a_page_mapped_just_now", rounds);
    let [refused, waited, ..] = end.out;
    println!(
        "a CPU refused a page that was there already, in {refused} of {rounds} rounds. In {waited} the program was \
         waiting for it"
    );
}

//! `carrick-mem` on this machine's real CPUs: `kernel/memory_tests.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod machine;

use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::MEMORY;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("memory", MEMORY));
fn passes(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

#[test]
fn freed_frames_are_never_read() {
    passes("freed_frames_are_never_read", 20_000);
}
/// The allocator itself stops the machine, and says why.
fn stops(test: &str, why: &str) {
    let crash = machine::stops(&KERNEL, test, 1);
    assert!(crash.why.contains(why), "{crash:?}");
}
const WRITTEN: &str = "wrote to memory after it was given back";
#[test]
fn control_written_after_it_was_freed() {
    stops("control_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_link_written_after_it_was_freed() {
    stops("control_link_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_piece_written_after_it_was_freed() {
    stops("control_piece_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_frame_given_back_twice() {
    stops(
        "control_frame_given_back_twice",
        "came back that wasn't out",
    );
}
#[test]
fn a_frame_that_claims_to_be_free() {
    passes("a_frame_that_claims_to_be_free", 200);
}
#[test]
fn stacks_are_reused() {
    passes("stacks_are_reused", 5_000);
}
#[test]
fn neighbouring_frames_or_no_memory() {
    let end = passes("neighbouring_frames_or_no_memory", 1_000);
    let [_, _, refused, long, single, ..] = end.out;
    println!("{refused} refused; then {long} of 2 MiB, or {single} single frames");
}
#[test]
fn the_last_ref_ends_at_a_drain_point() {
    passes("the_last_ref_ends_at_a_drain_point", 5_000);
}
#[test]
fn a_pool_knows_who_is_live() {
    let end = passes("a_pool_knows_who_is_live", 20_000);
    println!("they saw {} of each other's", end.out[0]);
}
#[test]
fn control_a_walk_after_a_stranger() {
    stops(
        "control_a_walk_after_a_stranger",
        "a walk goes on after an object of another pool",
    );
}
#[test]
fn collections_keep_what_they_hold() {
    passes("collections_keep_what_they_hold", 20);
}
#[test]
fn an_empty_space_gives_back_its_root() {
    passes("an_empty_space_gives_back_its_root", 20_000);
}

//! Slice 2's processes on this machine's real CPUs: `kernel/row_tests/family.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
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
#[test]
fn a_load_sets_a_thread_pointer() {
    passes("a_load_sets_a_thread_pointer", 200);
}
#[test]
fn a_copy_goes_on_where_it_was() {
    passes("a_copy_goes_on_where_it_was", 200);
}
#[test]
fn a_parent_killed_before_the_commit_has_no_child() {
    passes("a_parent_killed_before_the_commit_has_no_child", 200);
}
#[test]
fn a_child_killed_before_its_first_step() {
    passes("a_child_killed_before_its_first_step", 200);
}
#[test]
fn an_inside_launch_runs() {
    passes("an_inside_launch_runs", 200);
}
#[test]
fn an_abandoned_child_leaves_nothing() {
    passes("an_abandoned_child_leaves_nothing", 200);
}
#[test]
fn a_fork_without_memory_leaves_nothing() {
    let end = passes("a_fork_without_memory_leaves_nothing", 1);
    let places = end.out[1];
    println!("a fork can fail at {places} places");
    // A change that gives a fork more to allocate, or less, changes this number too. The program hasn't touched its stack by
    // then, so nothing is allocated for that. Nobody has read an Arm CPU's number yet.
    if cfg!(target_arch = "x86_64") {
        assert_eq!(places, 12, "at so many places a fork can fail")
    }
}
#[test]
fn a_container_ends_with_its_first_process() {
    passes("a_container_ends_with_its_first_process", 200);
}
#[test]
fn a_container_ends_as_a_process_forks() {
    let end = passes("a_container_ends_as_a_process_forks", 200);
    println!(
        "a commit met {} ends by others and {} by the first process",
        end.out[1], end.out[4]
    );
}

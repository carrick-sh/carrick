//! `carrick-mem` on this machine's real CPUs: `kernel/memory.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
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
#[test]
fn a_right_goes_everywhere() {
    passes("a_right_goes_everywhere", 20_000);
}
#[test]
fn a_change_costs_one_flush() {
    passes("a_change_costs_one_flush", 100);
}
#[test]
fn a_right_that_is_added_works_at_once() {
    passes("a_right_that_is_added_works_at_once", 20_000);
}
#[test]
fn a_space_gives_back_every_frame() {
    passes("a_space_gives_back_every_frame", 300);
}
#[test]
fn a_transfer_stops_at_a_hole() {
    passes("a_transfer_stops_at_a_hole", 5_000);
}
#[test]
fn a_copy_carries_on_where_it_stopped() {
    passes("a_copy_carries_on_where_it_stopped", 1_000);
}
#[test]
fn control_copy_into_another_space() {
    stops(
        "control_copy_into_another_space",
        "slice 2: another program's memory",
    );
}
#[test]
fn what_a_space_refuses() {
    passes("what_a_space_refuses", 100);
}
#[test]
fn an_unmapped_page_is_gone_everywhere() {
    passes("an_unmapped_page_is_gone_everywhere", 20_000);
}
#[test]
fn a_mapping_is_cut_anywhere() {
    passes("a_mapping_is_cut_anywhere", 300);
}
#[test]
fn every_cpu_cuts_one_space() {
    passes("every_cpu_cuts_one_space", 1_800);
}
#[test]
fn unmap_beside_a_copy() {
    passes("unmap_beside_a_copy", 3_000);
}
#[test]
fn a_mapping_takes_anothers_place() {
    passes("a_mapping_takes_anothers_place", 5_000);
}
#[test]
fn more_than_64_pages_go_in_turns() {
    passes("more_than_64_pages_go_in_turns", 20);
}
#[test]
fn ids_are_reused_safely() {
    passes("ids_are_reused_safely", 20_000);
}
#[test]
fn a_child_sees_what_was_there() {
    passes("a_child_sees_what_was_there", 200);
}
#[test]
fn both_write_and_neither_sees_it() {
    passes("both_write_and_neither_sees_it", 5_000);
}
#[test]
fn each_step_costs_what_it_must() {
    passes("each_step_costs_what_it_must", 200);
}
#[test]
fn the_last_one_keeps_the_page() {
    passes("the_last_one_keeps_the_page", 5_000);
}
#[test]
fn a_right_never_opens_a_shared_page() {
    passes("a_right_never_opens_a_shared_page", 5_000);
}
#[test]
fn a_child_opens_what_it_never_touched() {
    passes("a_child_opens_what_it_never_touched", 2_000);
}
#[test]
fn a_cut_mapping_forks_its_pages_once() {
    passes("a_cut_mapping_forks_its_pages_once", 1_000);
}
#[test]
fn a_fork_gives_back_every_frame() {
    passes("a_fork_gives_back_every_frame", 1_000);
}
#[test]
fn a_child_writes_from_a_page_it_never_touched() {
    passes("a_child_writes_from_a_page_it_never_touched", 500);
}
#[test]
fn a_status_goes_into_a_shared_page() {
    passes("a_status_goes_into_a_shared_page", 5_000);
}
#[test]
fn a_fork_beside_a_writer() {
    passes("a_fork_beside_a_writer", 5_000);
}
#[test]
fn two_forks_of_one_space() {
    passes("two_forks_of_one_space", 5_000);
}
#[test]
fn two_cpus_break_one_page() {
    passes("two_cpus_break_one_page", 5_000);
}
#[test]
fn a_reader_never_sees_the_old_page() {
    passes("a_reader_never_sees_the_old_page", 5_000);
}
/// Each of three CPUs has a part of its own in it.
#[test]
fn an_old_page_goes_after_the_flush() {
    machine::passes_with(&KERNEL, "an_old_page_goes_after_the_flush", 3, 5_000);
}
#[test]
fn parent_and_child_write_at_once() {
    passes("parent_and_child_write_at_once", 5_000);
}
#[test]
fn a_copy_finds_what_another_cpu_has_mapped() {
    passes("a_copy_finds_what_another_cpu_has_mapped", 5_000);
}
#[test]
fn a_fork_beside_a_copy() {
    passes("a_fork_beside_a_copy", 5_000);
}
#[test]
fn code_runs_whichever_way_it_comes() {
    passes("code_runs_whichever_way_it_comes", 5_000);
}
#[test]
fn a_big_space_is_written_again() {
    let end = passes("a_big_space_is_written_again", 20);
    let [own, fork, shared, last, ..] = end.out;
    println!(
        "nanoseconds for each page, the best of 20: its own {own}, a fork {fork}, shared {shared}, \
         and shared with nobody any more {last}"
    );
}
#[test]
fn code_runs_once_it_may() {
    passes("code_runs_once_it_may", 5_000);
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

//! Pages that two spaces share, on this machine's real CPUs: `kernel/shared_tests.rs` says what each test does, and
//! `kernel/object_tests.rs` for memory that they share on purpose, and `kernel/file_tests.rs` and `kernel/mapped_file_tests.rs` for files in memory.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these stops")]
mod machine;

use carrick_bare::{End, TestKernel};
use carrick_ladder::{kernels::MEMORY, old_entries};
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("memory", MEMORY));
fn passes(test: &str, rounds: u32) -> End {
    let end = machine::passes(&KERNEL, test, rounds);
    let [.., old, rights] = end.out;
    if old > 0 {
        old_entries::tells(test, old, rights)
    }
    end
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
fn a_writer_beside_forks_flushes_for_copies_only() {
    passes("a_writer_beside_forks_flushes_for_copies_only", 500);
}
/// Whether this CPU refuses the same write twice is up to it. So the log says how often it did, also if that is never (#5362).
#[test]
fn an_old_entry_comes_back() {
    const ROUNDS: u32 = 1_000;
    let end = passes("an_old_entry_comes_back", ROUNDS);
    let [.., old, rights] = end.out;
    assert_eq!(rights, u64::from(ROUNDS), "each round has one right back");
    if old == 0 {
        old_entries::tells("an_old_entry_comes_back", old, rights)
    }
}
#[test]
fn a_fault_ends_on_another_cpu() {
    passes("a_fault_ends_on_another_cpu", 2_000);
}
#[test]
fn an_old_entry_does_no_harm() {
    passes("an_old_entry_does_no_harm", 2_000);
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
fn a_child_has_the_highest_pages() {
    passes("a_child_has_the_highest_pages", 1_000);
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
fn whoever_writes_first_copies() {
    passes("whoever_writes_first_copies", 2_000);
}
#[test]
fn a_fork_beside_a_copy() {
    passes("a_fork_beside_a_copy", 5_000);
}
#[test]
fn a_copy_finds_what_another_cpu_has_mapped() {
    passes("a_copy_finds_what_another_cpu_has_mapped", 5_000);
}
#[test]
fn a_child_touches_what_its_parent_never_had() {
    passes("a_child_touches_what_its_parent_never_had", 1_000);
}
#[test]
fn parent_and_child_touch_a_new_page_at_once() {
    passes("parent_and_child_touch_a_new_page_at_once", 5_000);
}
#[test]
fn a_fork_in_the_middle_of_a_touch() {
    passes("a_fork_in_the_middle_of_a_touch", 5_000);
}
#[test]
fn a_touch_waits_for_a_fork() {
    passes("a_touch_waits_for_a_fork", 5_000);
}
#[test]
fn a_touch_comes_between_two_pieces() {
    passes("a_touch_comes_between_two_pieces", 300);
}
#[test]
fn a_child_sees_one_moment() {
    passes("a_child_sees_one_moment", 1_000);
}
#[test]
fn a_write_comes_before_the_flush() {
    // Nothing is left to luck: each round has all its meetings, and on our own arm64 CPU ten of them take 0.7 seconds.
    const ROUNDS: u32 = 100;
    passes("a_write_comes_before_the_flush", ROUNDS);
}
#[test]
fn a_fork_finds_each_open_page() {
    passes("a_fork_finds_each_open_page", 1_000);
}
#[test]
fn what_goes_in_one_stays_in_the_other() {
    passes("what_goes_in_one_stays_in_the_other", 20);
}
#[test]
fn two_that_leave_one_list_at_once() {
    passes("two_that_leave_one_list_at_once", 300);
}
#[test]
fn two_neighbours_change_one_list_at_once() {
    passes("two_neighbours_change_one_list_at_once", 5_000);
}
#[test]
fn a_child_reads_before_it_has_flushed() {
    passes("a_child_reads_before_it_has_flushed", 2_000);
}
#[test]
fn three_generations_in_any_order() {
    passes("three_generations_in_any_order", 20);
}
#[test]
fn a_family_does_anything() {
    passes("a_family_does_anything", 200);
}
#[test]
fn both_find_the_same_new_page() {
    passes("both_find_the_same_new_page", 500);
}
#[test]
fn a_fork_leaves_shared_memory_open() {
    passes("a_fork_leaves_shared_memory_open", 2_000);
}
#[test]
fn one_list_has_both() {
    passes("one_list_has_both", 200);
}
#[test]
fn the_last_one_frees_it() {
    passes("the_last_one_frees_it", 1_000);
}
#[test]
fn the_last_mapping_keeps_its_pages_until_the_flush() {
    passes("the_last_mapping_keeps_its_pages_until_the_flush", 200);
}
#[test]
fn a_program_reads_a_page_of_the_kernel() {
    passes("a_program_reads_a_page_of_the_kernel", 1_000);
}
#[test]
fn what_is_left_shows_the_same_pages() {
    passes("what_is_left_shows_the_same_pages", 1_000);
}
#[test]
fn shared_memory_goes_elsewhere() {
    passes("shared_memory_goes_elsewhere", 1_000);
}
#[test]
fn whose_a_place_is() {
    passes("whose_a_place_is", 1_000);
}
#[test]
fn nobody_gets_a_number_twice() {
    passes("nobody_gets_a_number_twice", 1_000);
}
#[test]
fn two_bring_one_page_at_once() {
    passes("two_bring_one_page_at_once", 5_000);
}
#[test]
fn a_writer_of_shared_memory_goes_on() {
    passes("a_writer_of_shared_memory_goes_on", 6_000);
}
#[test]
fn a_read_brings_what_is_there() {
    passes("a_read_brings_what_is_there", 100);
}
#[test]
fn nobody_writes_through_what_a_read_brought() {
    passes("nobody_writes_through_what_a_read_brought", 500);
}
#[test]
fn a_fork_finds_what_a_read_brought() {
    passes("a_fork_finds_what_a_read_brought", 1000);
}
#[test]
fn a_read_stays_in_its_mapping() {
    passes("a_read_stays_in_its_mapping", 1000);
}
#[test]
fn a_read_leaves_what_has_an_entry() {
    passes("a_read_leaves_what_has_an_entry", 1000);
}
#[test]
fn a_read_beside_a_read() {
    passes("a_read_beside_a_read", 1000);
}
#[test]
fn a_file_does_what_bytes_do() {
    passes("a_file_does_what_bytes_do", 300);
}
#[test]
fn a_full_tree_says_how_much_is_in() {
    passes("a_full_tree_says_how_much_is_in", 500);
}
#[test]
fn all_files_leave_some_memory() {
    passes("all_files_leave_some_memory", 1);
}
#[test]
fn where_a_file_ends() {
    passes("where_a_file_ends", 500);
}
#[test]
fn bytes_come_before_the_length() {
    passes("bytes_come_before_the_length", 500);
}
#[test]
fn a_kill_ends_a_long_write() {
    passes("a_kill_ends_a_long_write", 1);
}
#[test]
fn a_long_read_gives_way_and_ends() {
    passes("a_long_read_gives_way_and_ends", 1);
}
#[test]
fn a_list_takes_room_too() {
    passes("a_list_takes_room_too", 1);
}
#[test]
fn a_refusal_gives_room_back() {
    passes("a_refusal_gives_room_back", 1);
}
#[test]
fn a_cut_gives_room_back_last() {
    passes("a_cut_gives_room_back_last", 1);
}
#[test]
fn a_long_cut_in_a_block_takes_all() {
    passes("a_long_cut_in_a_block_takes_all", 1);
}
#[test]
fn a_cut_keeps_the_turn() {
    passes("a_cut_keeps_the_turn", 200);
}
#[test]
fn a_wait_for_the_turn_ends() {
    passes("a_wait_for_the_turn_ends", 200);
}
#[test]
fn two_at_the_end_lose_nothing() {
    passes("two_at_the_end_lose_nothing", 1000);
}
#[test]
fn two_write_with_one_position() {
    passes("two_write_with_one_position", 1000);
}
#[test]
fn a_file_is_written_from_a_file() {
    passes("a_file_is_written_from_a_file", 5);
}
#[test]
fn a_longer_file_shows_zeros() {
    passes("a_longer_file_shows_zeros", 200);
}
#[test]
fn a_private_write_is_a_copy() {
    passes("a_private_write_is_a_copy", 1);
}
#[test]
fn a_cut_takes_copies_too() {
    passes("a_cut_takes_copies_too", 1);
}
#[test]
fn a_childs_copies_stay() {
    passes("a_childs_copies_stay", 1);
}
#[test]
fn a_fork_looks_at_the_parents_mappings() {
    passes("a_fork_looks_at_the_parents_mappings", 1);
}
#[test]
fn a_fork_beside_a_cut_of_copies() {
    passes("a_fork_beside_a_cut_of_copies", 200);
}
#[test]
fn a_mapping_ends_with_its_file() {
    passes("a_mapping_ends_with_its_file", 200);
}
#[test]
fn a_hole_needs_room() {
    passes("a_hole_needs_room", 200);
}
#[test]
fn a_cut_takes_pages_from_programs() {
    passes("a_cut_takes_pages_from_programs", 10);
}
#[test]
fn a_cut_finds_a_file_behind_many_others() {
    passes("a_cut_finds_a_file_behind_many_others", 20);
}
#[test]
fn a_files_pages_count_while_they_are_there() {
    passes("a_files_pages_count_while_they_are_there", 200);
}
#[test]
fn a_files_pages_move_and_fork() {
    passes("a_files_pages_move_and_fork", 10);
}
#[test]
fn a_write_of_nothing_leaves_nothing() {
    passes("a_write_of_nothing_leaves_nothing", 200);
}
#[test]
fn a_file_copies_from_itself() {
    passes("a_file_copies_from_itself", 200);
}
#[test]
fn a_cut_beside_another_cpu() {
    passes("a_cut_beside_another_cpu", 200);
}
#[test]
fn a_touch_beside_a_cut() {
    passes("a_touch_beside_a_cut", 200);
}
#[test]
fn a_touch_where_a_cut_has_been() {
    passes("a_touch_where_a_cut_has_been", 200);
}
#[test]
fn the_last_mapping_keeps_its_file() {
    passes("the_last_mapping_keeps_its_file", 100);
}
#[test]
fn a_memory_ends_after_the_cut() {
    passes("a_memory_ends_after_the_cut", 200);
}

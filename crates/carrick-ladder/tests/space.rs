//! Address spaces on this machine's real CPUs: `kernel/space_tests.rs` says what each test does, and
//! `kernel/new_pages_tests.rs` for the first touch of new memory.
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
fn a_page_comes_at_the_first_touch() {
    passes("a_page_comes_at_the_first_touch", 200);
}
#[test]
fn two_cpus_touch_one_new_page() {
    passes("two_cpus_touch_one_new_page", 5_000);
}
#[test]
fn a_large_mapping_costs_nothing() {
    passes("a_large_mapping_costs_nothing", 200);
}
#[test]
fn memory_runs_out_at_a_touch() {
    passes("memory_runs_out_at_a_touch", 5);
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
fn a_copy_into_another_space() {
    passes("a_copy_into_another_space", 5_000);
}
#[test]
fn a_copy_in_pieces_into_another_space() {
    passes("a_copy_in_pieces_into_another_space", 5_000);
}
#[test]
fn bytes_that_nobody_may_change() {
    passes("bytes_that_nobody_may_change", 2_000);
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
fn a_moved_page_is_gone_everywhere() {
    passes("a_moved_page_is_gone_everywhere", 20_000);
}
#[test]
fn a_forgotten_page_is_gone_everywhere() {
    passes("a_forgotten_page_is_gone_everywhere", 20_000);
}
#[test]
fn the_heap_grows_and_shrinks() {
    passes("the_heap_grows_and_shrinks", 300);
}
#[test]
fn a_heap_that_meets_a_mapping() {
    passes("a_heap_that_meets_a_mapping", 100);
}
#[test]
fn a_mapping_is_cut_anywhere() {
    passes("a_mapping_is_cut_anywhere", 300);
}
#[test]
fn alike_neighbours_are_one() {
    passes("alike_neighbours_are_one", 20);
}
#[test]
fn a_long_change_is_one() {
    passes("a_long_change_is_one", 100);
}
#[test]
fn what_is_gone_costs_nothing() {
    passes("what_is_gone_costs_nothing", 20);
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
fn a_copy_beside_an_unmap() {
    passes("a_copy_beside_an_unmap", 2_000);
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
fn new_pages_in_order_come_together() {
    passes("new_pages_in_order_come_together", 50);
}
#[test]
fn new_pages_here_and_there_come_alone() {
    passes("new_pages_here_and_there_come_alone", 50);
}
#[test]
fn a_new_page_takes_few_holds() {
    passes("a_new_page_takes_few_holds", 20);
}
#[test]
fn new_pages_stay_in_their_place() {
    passes("new_pages_stay_in_their_place", 200);
}
#[test]
fn new_code_comes_page_by_page() {
    passes("new_code_comes_page_by_page", 200);
}
#[test]
fn a_block_goes_in_one() {
    passes("a_block_goes_in_one", 20);
}
#[test]
fn the_most_pages_are_known() {
    passes("the_most_pages_are_known", 200);
}
#[test]
fn new_pages_go_back_one_by_one() {
    passes("new_pages_go_back_one_by_one", 200);
}
#[test]
fn a_child_has_new_pages_of_its_own() {
    passes("a_child_has_new_pages_of_its_own", 500);
}
#[test]
fn whoever_needs_memory_gets_what_came_along() {
    passes("whoever_needs_memory_gets_what_came_along", 1);
}
/// No mistake: KVM bare run of `unused::pages_unmapped_without_memory_come_back`, which `LeftBehindPagesStay` names.
#[test]
fn pages_unmapped_without_memory_come_back() {
    passes("pages_unmapped_without_memory_come_back", 1);
}
#[test]
fn a_change_gets_what_came_along() {
    passes("a_change_gets_what_came_along", 20);
}
#[test]
fn somebody_writes_as_a_page_goes() {
    passes("somebody_writes_as_a_page_goes", 20);
}
#[test]
fn somebody_writes_as_a_fork_settles() {
    passes("somebody_writes_as_a_fork_settles", 200);
}
#[test]
fn somebody_is_there_before_new_pages() {
    passes("somebody_is_there_before_new_pages", 2000);
}
/// Nothing passes or fails here but by itself, so only a person runs it, with nothing else on the machine. The kernel's own
/// checks would be measured too, so they are off:
///
/// ```sh
/// CARGO_PROFILE_CHECKED_DEBUG_ASSERTIONS=false CARGO_TARGET_DIR=target/times \
///     cargo test -p carrick-ladder --test space touches_in_time -- --ignored --nocapture
/// ```
#[test]
#[ignore = "it only measures"]
fn touches_in_time() {
    println!("Ticks of the CPU's clock for one touch of a new page");
    println!("CPUs   all in one mapping   each in its own   all in one, from the last page down");
    for cpus in [1, 2, 4, 8] {
        let end = machine::passes_with(&KERNEL, "touches_in_time", cpus, 50);
        let [.., one, own, down, _] = end.out;
        let [one, own, down] = [one, own, down].map(|ticks| ticks / u64::from(cpus));
        println!("{cpus:4} {one:20} {own:17} {down:20}")
    }
}

//! The rows of `kernel/space_tests.rs`.
use super::each_cpu;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("a_right_goes_everywhere"),
    each_cpu("a_change_costs_one_flush"),
    each_cpu("a_right_that_is_added_works_at_once"),
    each_cpu("a_space_gives_back_every_frame"),
    each_cpu("a_page_comes_at_the_first_touch"),
    each_cpu("two_cpus_touch_one_new_page"),
    each_cpu("a_large_mapping_costs_nothing"),
    each_cpu("memory_runs_out_at_a_touch"),
    each_cpu("a_transfer_stops_at_a_hole"),
    each_cpu("a_copy_carries_on_where_it_stopped"),
    each_cpu("a_copy_into_another_space"),
    each_cpu("a_copy_in_pieces_into_another_space"),
    each_cpu("bytes_that_nobody_may_change"),
    each_cpu("what_a_space_refuses"),
    each_cpu("an_unmapped_page_is_gone_everywhere"),
    each_cpu("the_heap_grows_and_shrinks"),
    each_cpu("a_heap_that_meets_a_mapping"),
    each_cpu("a_mapping_is_cut_anywhere"),
    each_cpu("alike_neighbours_are_one"),
    each_cpu("a_long_change_is_one"),
    each_cpu("what_is_gone_costs_nothing"),
    each_cpu("every_cpu_cuts_one_space"),
    each_cpu("unmap_beside_a_copy"),
    each_cpu("a_copy_beside_an_unmap"),
    each_cpu("a_mapping_takes_anothers_place"),
    each_cpu("more_than_64_pages_go_in_turns"),
    each_cpu("ids_are_reused_safely"),
    each_cpu("touches_in_time"),
];

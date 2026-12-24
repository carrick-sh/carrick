//! The rows of `kernel/shared_tests.rs`.
use super::each_cpu;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("a_child_sees_what_was_there"),
    each_cpu("both_write_and_neither_sees_it"),
    each_cpu("each_step_costs_what_it_must"),
    each_cpu("the_last_one_keeps_the_page"),
    each_cpu("a_right_never_opens_a_shared_page"),
    each_cpu("a_child_opens_what_it_never_touched"),
    each_cpu("a_child_has_the_highest_pages"),
    each_cpu("a_cut_mapping_forks_its_pages_once"),
    each_cpu("a_fork_gives_back_every_frame"),
    each_cpu("a_child_writes_from_a_page_it_never_touched"),
    each_cpu("a_status_goes_into_a_shared_page"),
    each_cpu("a_fork_beside_a_writer"),
    each_cpu("two_forks_of_one_space"),
    each_cpu("two_cpus_break_one_page"),
    each_cpu("a_reader_never_sees_the_old_page"),
    each_cpu("an_old_page_goes_after_the_flush"),
    each_cpu("parent_and_child_write_at_once"),
    each_cpu("whoever_writes_first_copies"),
    each_cpu("a_fork_beside_a_copy"),
    each_cpu("a_copy_finds_what_another_cpu_has_mapped"),
    each_cpu("a_child_touches_what_its_parent_never_had"),
    each_cpu("parent_and_child_touch_a_new_page_at_once"),
    each_cpu("a_fork_in_the_middle_of_a_touch"),
    each_cpu("a_touch_waits_for_a_fork"),
    each_cpu("a_touch_comes_between_two_pieces"),
];

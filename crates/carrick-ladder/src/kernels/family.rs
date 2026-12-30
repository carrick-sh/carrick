//! The rows of `kernel/row_tests/family.rs`.
use super::in_all;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    in_all("who_gives_way_goes_last"),
    in_all("a_long_loop_breathes"),
    in_all("a_personality_changes_a_thread_pointer"),
    in_all("a_load_sets_a_thread_pointer"),
    in_all("a_copy_goes_on_where_it_was"),
    in_all("a_parent_killed_before_the_commit_has_no_child"),
    in_all("a_child_killed_before_its_first_step"),
    in_all("an_inside_launch_runs"),
    in_all("an_abandoned_child_leaves_nothing"),
    in_all("a_fork_without_memory_leaves_nothing"),
    in_all("a_container_ends_with_its_first_process"),
    in_all("a_container_ends_as_a_process_forks"),
];

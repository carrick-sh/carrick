//! The rows of `kernel/row_tests/members.rs`.
use super::in_all;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    in_all("a_new_thread_has_what_its_maker_gives_it"),
    in_all("the_last_thread_says_how_its_process_has_ended"),
    in_all("a_kill_comes_after_the_last_farewell"),
    in_all("each_thread_hears_of_an_end"),
    in_all("a_container_ends_in_small_holds"),
    in_all("a_thread_is_alone_and_makes_others_again"),
    in_all("sleepers_hear_that_one_wants_to_be_alone"),
    in_all("one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone"),
    in_all("an_abandoned_thread_leaves_nothing"),
    in_all("a_thread_without_memory_leaves_nothing"),
];

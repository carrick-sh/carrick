//! The rows of `kernel/row_tests/family.rs`.
use super::in_all;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    in_all("who_gives_way_goes_last"),
    in_all("a_long_loop_breathes"),
    in_all("a_personality_changes_a_thread_pointer"),
];

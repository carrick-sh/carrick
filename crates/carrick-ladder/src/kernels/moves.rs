//! The rows of `kernel/move_tests.rs`.
use super::each_cpu;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("a_move_costs_exactly_this"),
    each_cpu("a_child_keeps_what_its_parent_moves"),
    each_cpu("a_move_to_the_next_pages"),
    each_cpu("a_longer_mapping_is_one"),
    each_cpu("a_touch_beside_a_move"),
    each_cpu("new_pages_stay_out_of_a_move"),
    each_cpu("moves_in_time"),
];

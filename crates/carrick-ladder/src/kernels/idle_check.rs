//! The rows of `kernel/row_tests/idle_check.rs`.
use super::{fatal, in_all};
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    in_all("nobody_leaves_idle_during_the_check"),
    in_all("a_late_nudge_waits_for_the_check"),
    fatal("the_idle_check_names_a_lost_wake"),
    fatal("the_idle_check_counts_every_object"),
    fatal("the_idle_check_counts_no_object_twice"),
    fatal("the_idle_check_asks_each_process"),
    fatal("the_idle_check_looks_at_the_memory"),
    fatal("the_idle_check_measures_each_cpus_own_stack"),
];

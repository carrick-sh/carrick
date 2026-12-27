//! The rows of `kernel/row_tests/exec.rs`.
use super::{fatal, in_all};
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    in_all("a_program_becomes_another"),
    in_all("a_process_keeps_its_peak"),
    in_all("a_kill_beside_a_commit"),
    in_all("a_program_changes_2000_times"),
    in_all("an_old_space_goes_from_every_cpu"),
    fatal("an_old_space_has_to_be_released"),
    fatal("a_process_has_to_be_reopened"),
    fatal("a_sole_is_only_its_own_threads"),
];

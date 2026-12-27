//! The rows of `kernel/row_tests/programs.rs`.
use super::in_all;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    in_all("nothing_is_left_after_a_program"),
    in_all("two_programs_pass_a_token"),
    in_all("a_fault_ends_only_its_program"),
    in_all("a_program_keeps_its_registers"),
    in_all("a_deadline_passes_while_a_program_runs"),
    in_all("a_kill_ends_a_program"),
    in_all("a_kill_finds_a_program_at_its_new_cpu"),
    in_all("killed_programs_leave_the_token"),
    in_all("a_call_ends_its_own_program"),
    in_all("the_first_to_end_a_process_wins"),
    in_all("an_alert_reaches_a_program"),
    in_all("a_call_sets_a_time"),
    in_all("a_pocket_of_a_cpu_that_computes"),
];

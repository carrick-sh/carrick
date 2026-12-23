//! What can be asked of each of the ladder's own kernel files, in `kernel/`.
use carrick_bare::{CountRule, TestRule, TestSpec};

const fn in_all(name: &'static str) -> TestSpec {
    TestSpec {
        name,
        rule: TestRule::Done(CountRule::TotalInOut0),
    }
}
/// `carrick-kernel` on a real CPU: `kernel/rows.rs`, started by `tests/kernel.rs`.
pub const ROWS: &[TestSpec] = &[
    each_cpu("each_cpu_ran_a_thread"),
    in_all("two_threads_pass_a_token"),
    in_all("a_load_that_fails_ends_the_process"),
    in_all("a_launch_without_memory"),
    in_all("a_process_ends_in_order"),
    TestSpec {
        name: "a_panic_is_recorded",
        rule: TestRule::Fatal,
    },
    in_all("nothing_is_left_after_a_program"),
    in_all("an_idle_cpu_keeps_no_space"),
    in_all("a_wait_ends_in_time_on_an_idle_cpu"),
    in_all("an_earlier_time_moves_the_alarm"),
    in_all("a_busy_lock_is_left_to_whoever_waits"),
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
    TestSpec {
        name: "a_time_on_another_cpus_clock",
        rule: TestRule::Fatal,
    },
];

const fn each_cpu(name: &'static str) -> TestSpec {
    TestSpec {
        name,
        rule: TestRule::Done(CountRule::EachCpu),
    }
}
/// `carrick-mem` on a real CPU: `kernel/memory.rs`, started by `tests/memory.rs`.
pub const MEMORY: &[TestSpec] = &[
    each_cpu("freed_frames_are_never_read"),
    TestSpec {
        name: "control_written_after_it_was_freed",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "control_link_written_after_it_was_freed",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "control_piece_written_after_it_was_freed",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "control_frame_given_back_twice",
        rule: TestRule::Fatal,
    },
    each_cpu("a_frame_that_claims_to_be_free"),
    each_cpu("stacks_are_reused"),
    each_cpu("neighbouring_frames_or_no_memory"),
    each_cpu("the_last_ref_ends_at_a_drain_point"),
    each_cpu("collections_keep_what_they_hold"),
    each_cpu("an_empty_space_gives_back_its_root"),
    each_cpu("a_right_goes_everywhere"),
    each_cpu("a_change_costs_one_flush"),
    each_cpu("a_right_that_is_added_works_at_once"),
    each_cpu("a_space_gives_back_every_frame"),
    each_cpu("a_transfer_stops_at_a_hole"),
    each_cpu("a_copy_carries_on_where_it_stopped"),
    TestSpec {
        name: "control_copy_into_another_space",
        rule: TestRule::Fatal,
    },
    each_cpu("what_a_space_refuses"),
    each_cpu("an_unmapped_page_is_gone_everywhere"),
    each_cpu("a_mapping_is_cut_anywhere"),
    each_cpu("every_cpu_cuts_one_space"),
    each_cpu("unmap_beside_a_copy"),
    each_cpu("a_mapping_takes_anothers_place"),
    each_cpu("more_than_64_pages_go_in_turns"),
    each_cpu("ids_are_reused_safely"),
    each_cpu("code_runs_once_it_may"),
    each_cpu("code_runs_whichever_way_it_comes"),
    each_cpu("a_segment_that_starts_inside_a_page"),
    each_cpu("a_stack_ends_at_a_hole"),
    each_cpu("a_program_too_big_for_memory_is_not_started"),
    each_cpu("a_file_that_is_no_program_is_refused"),
];

//! What can be asked of each of the ladder's own kernel files, in `kernel/`.
use carrick_bare::{CountRule, TestRule, TestSpec};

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
    each_cpu("code_runs_once_it_may"),
    each_cpu("code_runs_whichever_way_it_comes"),
];

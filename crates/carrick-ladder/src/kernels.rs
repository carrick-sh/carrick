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
];

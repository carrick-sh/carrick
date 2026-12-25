//! The rows of `kernel/memory_tests.rs`.
use super::{each_cpu, fatal};
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("freed_frames_are_never_read"),
    fatal("control_written_after_it_was_freed"),
    fatal("control_link_written_after_it_was_freed"),
    fatal("control_piece_written_after_it_was_freed"),
    fatal("control_frame_given_back_twice"),
    each_cpu("a_frame_that_claims_to_be_free"),
    each_cpu("stacks_are_reused"),
    each_cpu("neighbouring_frames_or_no_memory"),
    each_cpu("the_last_ref_ends_at_a_drain_point"),
    each_cpu("a_pool_knows_who_is_live"),
    fatal("control_a_walk_after_a_stranger"),
    each_cpu("collections_keep_what_they_hold"),
    each_cpu("an_empty_space_gives_back_its_root"),
    each_cpu("stock_frames_are_zeros"),
    each_cpu("stock_coalesces_and_splits"),
    each_cpu("stock_one_batch_for_host_check"),
    fatal("control_dropped_untouched_stock_batch"),
    fatal("control_dropped_touched_stock_batch"),
    fatal("control_written_after_it_was_stocked"),
];

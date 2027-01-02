//! Planted mistakes in the stack-frame size check (`carrick-frames`).
use carrick_wire::mistakes;

mistakes! {
    /// The lint for large frames lets every one pass. The tree looks clean, until some thread is deep in the kernel.
    AnyFrameWillDo => ["carrick-ladder a_large_frame_is_named" says "a large frame passes on x86-64"];
    /// The compiler no longer writes how large the frames are. So the lint has none to look at, and that looks clean too.
    ASizeMayBeMissing => ["carrick-ladder a_kernel_without_sizes_isnt_clean" says "a kernel without sizes passes"];
    /// Only the last frame of a way counts. So each can grow, and a fork gets deeper unnoticed.
    OnlyTheLastFrameCounts => ["carrick-frames ways::tests::all_frames_on_the_deepest_way_count" says "all of its frames"];
    /// A call through a pointer leads nowhere. So names, links and writes are in no sum, and can get as deep as they like.
    NobodyFollowsAPointer => ["carrick-frames ways::tests::a_pointer_leads_to_each_tree_and_to_what_somebody_above_made" says "through a pointer"];
    /// Whoever lets go of an object may reach each closure that somebody above has made, so two ways that never meet are in one sum.
    ALastRefGoesAnywhere => ["carrick-frames ways::tests::a_last_ref_leads_to_no_closure" says "it only buries"];
    /// On arm64 a table lies at the beginning of a page, and everybody who wants something else in that page seems to lend it. Then ways go where no code does.
    EveryPageIsATable => ["carrick-frames pointers::tests::a_register_is_followed_to_its_call" says "only its page"];
    /// A function in a struct passes for a closure, so a hold of a spinlock leads to whatever somebody above has lent.
    AStructIsALoan => ["carrick-frames pointers::tests::what_is_done_with_a_part_is_no_closure" says "a part of what it has"];
    /// What a call gives back passes for what was in the register before, so a closure that it gives back is in no sum.
    ACallGivesNothingBack => ["carrick-frames pointers::tests::what_a_call_gives_back_is_something_new" says "a closure that it got"];
    /// The code behind a jump has the registers of whatever stands above it, and not those of the jump. So the end of an object passes for a closure.
    AJumpChangesNothing => ["carrick-frames pointers::tests::a_jump_takes_its_registers_along" says "its count went down before the jump"];
    /// Nobody remembers a jump that leads back. So in a loop over many objects, whatever buries one has the registers of something else.
    NobodyJumpsBack => ["carrick-frames pointers::tests::a_jump_back_takes_them_along_too" says "the jump is further down"];
    /// A count is only looked for 16 bytes behind a register. The compiler often has another address at hand, and then the end of an object leads nowhere.
    ACountHasOnePlace => ["carrick-frames pointers::tests::a_pool_is_the_word_behind_a_count" says "its object begins 16 bytes behind the register"];
    /// Whoever makes an object asks its pool through a pointer, and nobody knows that the pool asks the heap. So that wait is in no sum.
    APoolHasItsMemory => ["carrick-frames ways::tests::a_new_object_asks_for_memory" says "a pool asks the heap"];
    /// An instruction of x86-64 may begin at any byte. So the end of one and the beginning of the next pass for a jump, and a way is in the sum that isn't there.
    AnInstructionBeginsAnywhere => ["carrick-frames ways::tests::a_call_is_an_instruction" says "no jump"];
    /// The object-size check lets every heap block pass, even when a guarded type spills into the next block.
    AnyObjectBlockWillDo => ["carrick-frames objects::tests::guard_catches_one_word_growth_and_missing_type" says "too large"];
    /// The object-size check accepts empty compiler output or a missing wrapper kind without failing.
    ObjectSizesMayBeMissing => ["carrick-frames objects::tests::empty_output_and_missing_kind_are_rejected" says "empty output must fail"];
}

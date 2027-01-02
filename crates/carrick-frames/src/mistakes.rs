//! Planted mistakes in the stack-frame size check (`carrick-frames`).
use carrick_wire::mistakes;

mistakes! {
    /// The lint for large frames lets every one pass. The tree looks clean, until some thread is deep in the kernel.
    AnyFrameWillDo => ["carrick-ladder a_large_frame_is_named" says "a large frame passes on x86-64"];
    /// The compiler no longer writes how large the frames are. So the lint has none to look at, and that looks clean too.
    ASizeMayBeMissing => ["carrick-ladder a_kernel_without_sizes_isnt_clean" says "a kernel without sizes passes"];
    /// Only the last frame of a way counts. So each can grow, and a fork gets deeper unnoticed.
    OnlyTheLastFrameCounts => ["carrick-frames ways::tests::all_frames_on_the_deepest_way_count" says "all of its frames"];
    /// The object-size check lets every heap block pass, even when a guarded type spills into the next block.
    AnyObjectBlockWillDo => ["carrick-frames objects::tests::guard_catches_one_word_growth_and_missing_type" says "too large"];
    /// The object-size check accepts empty compiler output or a missing wrapper kind without failing.
    ObjectSizesMayBeMissing => ["carrick-frames objects::tests::empty_output_and_missing_kind_are_rejected" says "empty output must fail"];
}

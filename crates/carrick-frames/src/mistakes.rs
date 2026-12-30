//! Planted mistakes in the stack-frame size check (`carrick-frames`).
use carrick_wire::mistakes;

mistakes! {
    /// The lint for large frames lets every one pass. The tree looks clean, until some thread is deep in the kernel.
    AnyFrameWillDo => ["carrick-ladder a_large_frame_is_named" says "a large frame passes on x86-64"];
    /// The compiler no longer writes how large the frames are. So the lint has none to look at, and that looks clean too.
    ASizeMayBeMissing => ["carrick-ladder a_kernel_without_sizes_isnt_clean" says "a kernel without sizes passes"];
}

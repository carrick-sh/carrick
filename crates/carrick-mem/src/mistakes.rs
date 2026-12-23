//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A frame that was used before is given out with what somebody wrote there.
    FrameNotZeroed => ["carrick-ladder freed_frames_are_never_read" says "a frame wasn't zeroed"];
    /// Neighbouring frames begin anywhere, and not at a multiple of their size.
    RunNotAligned => ["carrick-ladder neighbouring_frames_or_no_memory" says "aren't aligned"];
    /// A space keeps a count on its first page table, so the frame never comes back.
    RootStaysOut => ["carrick-ladder an_empty_space_gives_back_its_root"
        says "the tables of old spaces came back"];
}

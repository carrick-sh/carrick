//! What can go wrong in `node.rs`, and who notices.
carrick_wire::mistakes! {
    /// A file wait passes `Until::default()` instead of listening for fatal signals, so SIGQUIT
    /// leaves a thread stuck in a host wait.
    AFileWaitIsDeafToSignals => ["carrick-guest-linux paths::tests::a_fatal_signal_ends_every_file_wait"
        says "SIGQUIT did not end the wait"];
    /// A write finds no memory for a page of the program after some bytes are in. It only says how many, and the program lives on without its page.
    AWriteForgetsWhyItEnded => ["carrick-ladder memory_may_run_out_anywhere_since_slice_5"
        says "writes_files at Write: nobody has said that this may come of it"];
    /// A file of the image has to be copied, and there is no room. Nobody can tell that from a call that says something wrong.
    NoRoomForACopyIsAnyError => ["carrick-ladder memory_may_run_out_anywhere_since_slice_5"
        says "second_names-image at Openat: not as on Linux"];
}

//! What can go wrong in `node.rs`, and who notices.
carrick_wire::mistakes! {
    /// A file wait passes `Until::default()` instead of listening for fatal signals, so SIGQUIT
    /// leaves a thread stuck in a host wait.
    AFileWaitIsDeafToSignals => ["carrick-guest-linux paths::tests::a_fatal_signal_ends_every_file_wait"
        says "SIGQUIT did not end the wait"];
}

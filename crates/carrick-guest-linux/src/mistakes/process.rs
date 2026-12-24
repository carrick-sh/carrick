//! What can go wrong in `process.rs`, and who notices.
carrick_wire::mistakes! {
    /// A child has its number and all else that its family needs, and then the kernel has no memory for it. Nobody else gets that
    /// number again.
    FailedForkKeepsTheNumber => ["carrick-ladder a_fork_without_memory_is_refused"
        says "are out after a fork has failed"];
    /// A child asks for its parent's number, and hears that this is outside its container.
    NobodyHasAParent => ["carrick-ladder a_process_knows_who_it_is"
        says "what two processes hear"];
}

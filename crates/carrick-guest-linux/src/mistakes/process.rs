//! What can go wrong in `process.rs`, and who notices.
carrick_wire::mistakes! {
    /// A child has its number and all else that its family needs, and then the kernel has no memory for it. Nobody else gets that
    /// number again.
    FailedForkKeepsTheNumber => ["carrick-ladder a_fork_without_memory_is_refused"
        says "are out after a fork has failed"];
    /// A parent's place for the status is bad, and the wait says all the same that it has written it.
    ABadPlaceIsForgotten => ["carrick-ladder a_status_without_a_place" says "how the parent ended"];
    /// Whoever has ended, its parent hears that it was process 1.
    EveryWaitSays1 => [
        "carrick-ladder storm" says "not how this one ended: 1",
        "carrick-ladder thousand" says "children that ended with their own code: 0"];
    /// A child asks for its parent's number, and hears that this is outside its container.
    NobodyHasAParent => ["carrick-ladder a_process_knows_who_it_is"
        says "what two processes hear"];
}

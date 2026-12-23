//! What can go wrong in `container.rs`, and who notices.
carrick_wire::mistakes! {
    /// A container is ended before anybody is in it, and then its first process comes and never hears of it.
    StartsInWhatHasEnded => ["carrick-ladder a_stop_before_a_child_has_a_thread"
        says "a container has ended, and a process in it hasn't heard of it"];
}

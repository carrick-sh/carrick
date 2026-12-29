//! What can go wrong in `eventfd.rs`, and who notices.
carrick_wire::mistakes! {
    /// The number is full, and a `poll` that waits for room is told that nobody can wait for that.
    NobodyHearsOfRoom => ["carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a poll, until there is room"];
}
